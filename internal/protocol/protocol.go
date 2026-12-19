// Package protocol defines the structured JSON protocol spoken between the
// RelayCat manager, the forced-command remote handler and the root helper.
// Arbitrary remote shell commands are never part of this protocol.
package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	Version         = 1
	MaxRequestBytes = 1 << 20
)

// Operations. This allowlist is the complete remote management API.
const (
	OpSystemInfo     = "system.info"
	OpSingBoxInstall = "singbox.install"
	OpConfigApply    = "config.apply"
	OpConfigRollback = "config.rollback"
	OpBackupsList    = "backups.list"
	OpServiceStatus  = "service.status"
	OpServiceStart   = "service.start"
	OpServiceStop    = "service.stop"
	OpServiceRestart = "service.restart"
)

// Operation metadata for validation and error messages.
var allowedOps = map[string]bool{
	OpSystemInfo:     true,
	OpSingBoxInstall: true,
	OpConfigApply:    true,
	OpConfigRollback: true,
	OpBackupsList:    true,
	OpServiceStatus:  true,
	OpServiceStart:   true,
	OpServiceStop:    true,
	OpServiceRestart: true,
}

// Error codes returned by the remote helper.
const (
	ErrInvalidRequest            = "invalid_request"
	ErrUnsupportedOp             = "unsupported_op"
	ErrInvalidParams             = "invalid_params"
	ErrNotManaged                = "not_managed"
	ErrConfigCheckFailed         = "config_check_failed"
	ErrApplyFailedRolledBack     = "apply_failed_rolled_back"
	ErrApplyFailedNoPrev         = "apply_failed_no_previous"
	ErrApplyFailedRollbackFailed = "apply_failed_rollback_failed"
	ErrFirewallFailed            = "firewall_failed"
	ErrBackupNotFound            = "backup_not_found"
	ErrInstallFailed             = "install_failed"
	ErrServiceFailed             = "service_failed"
	ErrHelperFailed              = "helper_failed"
	ErrInternal                  = "internal_error"
)

// Request is a helper request. Params is an object specific to Op.
type Request struct {
	Version int             `json:"version"`
	Op      string          `json:"op"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Error is a structured remote error. It never contains PSKs or key material.
type Error struct {
	Code             string `json:"code"`
	Message          string `json:"message"`
	RolledBack       bool   `json:"rolled_back,omitempty"`
	PreviousRestored bool   `json:"previous_restored,omitempty"`
}

// Response is the helper/remote response.
type Response struct {
	Version int             `json:"version"`
	OK      bool            `json:"ok"`
	Data    json.RawMessage `json:"data,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// ValidOp reports whether op is part of the fixed remote API.
func ValidOp(op string) bool { return allowedOps[op] }

// OpName returns a short name for logging.
func OpName(op string) string {
	if allowedOps[op] {
		return op
	}
	return "unknown"
}

// OKResponse builds a successful response with JSON-encoded data.
func OKResponse(data any) Response {
	var raw json.RawMessage
	if data != nil {
		b, err := json.Marshal(data)
		if err != nil {
			return ErrResponse(ErrInternal, "failed to encode response")
		}
		raw = b
	}
	return Response{Version: Version, OK: true, Data: raw}
}

// ErrResponse builds an error response.
func ErrResponse(code, message string) Response {
	return Response{Version: Version, OK: false, Error: &Error{Code: code, Message: message}}
}

// ErrResponseRolledBack builds an apply failure response carrying rollback state.
func ErrResponseRolledBack(code, message string, rolledBack, previousRestored bool) Response {
	return Response{Version: Version, OK: false, Error: &Error{Code: code, Message: message, RolledBack: rolledBack, PreviousRestored: previousRestored}}
}

// DecodeRequest strictly parses and validates a request envelope. Unknown
// fields, wrong versions, unlisted operations, oversized bodies and trailing
// data are rejected before any privileged work happens.
func DecodeRequest(r io.Reader) (Request, error) {
	if r == nil {
		return Request{}, errors.New("nil request reader")
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return Request{}, fmt.Errorf("read request: %w", err)
	}
	if len(raw) > MaxRequestBytes {
		return Request{}, errors.New("request too large")
	}
	return DecodeRequestBytes(raw)
}

// DecodeRequestBytes is DecodeRequest over a byte slice.
func DecodeRequestBytes(raw []byte) (Request, error) {
	if len(raw) > MaxRequestBytes {
		return Request{}, errors.New("request too large")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, fmt.Errorf("invalid request JSON: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return Request{}, err
	}
	if req.Version != Version {
		return Request{}, fmt.Errorf("unsupported protocol version %d", req.Version)
	}
	if !ValidOp(req.Op) {
		return Request{}, fmt.Errorf("operation %q is not allowed", sanitizeOpName(req.Op))
	}
	if len(req.Params) == 0 {
		req.Params = json.RawMessage(`{}`)
	}
	return req, nil
}

func sanitizeOpName(op string) string {
	if len(op) > 40 {
		op = op[:40]
	}
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			return r
		}
		return '?'
	}, op)
}

func ensureEOF(dec *json.Decoder) error {
	var extra any
	err := dec.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("trailing JSON data")
	}
	return fmt.Errorf("trailing data: %w", err)
}

// DecodeParams strictly decodes op params into dst. Empty or null params are
// treated as an empty object. Unknown fields and trailing data are rejected.
func DecodeParams(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		trimmed = []byte("{}")
	}
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("params must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid params: %w", err)
	}
	if err := ensureEOF(dec); err != nil {
		return err
	}
	return nil
}

// EmptyParams is used by operations without parameters.
type EmptyParams struct{}

// InstallParams installs only the version pinned in the helper binary.
type InstallParams struct {
	Version string `json:"version"`
}

// ApplyParams carries a validated sing-box JSON object and a random version ID.
type ApplyParams struct {
	Config    json.RawMessage `json:"config"`
	VersionID string          `json:"version_id"`
}

// RollbackParams restores an encrypted config backup by ID.
type RollbackParams struct {
	BackupID string `json:"backup_id"`
}

var idRe = regexp.MustCompile(`^[a-f0-9]{16}$`)

// ValidateID validates random 16-hex IDs used for config versions and backups.
func ValidateID(id string) error {
	if !idRe.MatchString(id) {
		return errors.New("id must be 16 lowercase hex characters")
	}
	return nil
}

// --- Response data types ---

// ExistingService names a pre-existing service detected during inspection.
type ExistingService struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
}

// ConfigSummary is non-secret running-config metadata.
type ConfigSummary struct {
	Present bool   `json:"present"`
	Valid   bool   `json:"valid"`
	Method  string `json:"method,omitempty"`
	Port    int    `json:"port,omitempty"`
	Users   int    `json:"users"`
}

// SystemInfo is returned by system.info and never contains secrets.
type SystemInfo struct {
	Hostname         string            `json:"hostname"`
	OS               string            `json:"os"`
	OSVersion        string            `json:"os_version"`
	Arch             string            `json:"arch"`
	Systemd          bool              `json:"systemd"`
	ServiceManager   string            `json:"service_manager"`
	SingBoxInstalled bool              `json:"singbox_installed"`
	SingBoxVersion   string            `json:"singbox_version"`
	ServiceStatus    string            `json:"service_status"`
	ServiceSubState  string            `json:"service_sub_state"`
	Config           ConfigSummary     `json:"config"`
	BackupsCount     int               `json:"backups_count"`
	ExistingServices []ExistingService `json:"existing_services"`
	FirewallTools    []string          `json:"firewall_tools"`
	RelaycatHelperOK bool              `json:"relaycat_helper_ok"`
	Kernel           string            `json:"kernel,omitempty"`
}

// InstallResult is returned by singbox.install.
type InstallResult struct {
	Version          string `json:"version"`
	Path             string `json:"path"`
	SHA256           string `json:"sha256"`
	AlreadyInstalled bool   `json:"already_installed"`
	VerifiedVersion  string `json:"verified_version"`
}

// ApplyResult is returned after a successful verified deployment.
type ApplyResult struct {
	Status           string `json:"status"`
	VersionID        string `json:"version_id"`
	BackupID         string `json:"backup_id,omitempty"`
	ServiceStatus    string `json:"service_status"`
	ListenerVerified bool   `json:"listener_verified"`
	ProxyVerified    bool   `json:"proxy_verified"`
	TCPVerified      bool   `json:"tcp_verified"`
	UDPVerified      bool   `json:"udp_verified"`
	FirewallStatus   string `json:"firewall_status,omitempty"`
	FirewallNote     string `json:"firewall_note,omitempty"`
	Note             string `json:"note,omitempty"`
}

// BackupInfo describes one encrypted server-side config backup.
type BackupInfo struct {
	ID        string `json:"id"`
	CreatedAt int64  `json:"created_at"`
	Size      int64  `json:"size"`
}

// BackupsResult is returned by backups.list.
type BackupsResult struct {
	Backups []BackupInfo `json:"backups"`
}

// ServiceResult is returned by service.* operations.
type ServiceResult struct {
	Action string `json:"action"`
	Status string `json:"status"`
	Active bool   `json:"active"`
}
