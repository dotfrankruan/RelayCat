// Package model defines RelayCat's domain entities. Entities containing secrets
// are persisted only inside Vault-encrypted records.
package model

import "time"

// Server lifecycle statuses.
const (
	ServerStatusBootstrapping = "bootstrapping"
	ServerStatusBootstrapped  = "bootstrapped"
	ServerStatusInstalling    = "installing"
	ServerStatusReady         = "ready"
	ServerStatusError         = "error"
)

// Device lifecycle statuses.
const (
	DeviceStatusActive   = "active"
	DeviceStatusDisabled = "disabled"
	DeviceStatusRevoked  = "revoked"
)

// Credential states. A credential is only effective when both the credential
// is active and its owning device is active.
const (
	CredentialPending = "pending"
	CredentialActive  = "active"
	CredentialRevoked = "revoked"
)

// AllowedMethods lists the only supported SS2022 methods in phase 1.
var AllowedMethods = []string{"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm"}

// AllowedDeviceTypes are display categories for devices.
var AllowedDeviceTypes = []string{"laptop", "phone", "tablet", "router", "desktop", "other"}

// Server is the encrypted server record. ServerPSK and HostKey are secret or
// identifying and therefore never leave the encrypted record unredacted.
type Server struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	Host               string     `json:"host"`
	Port               int        `json:"port"`
	InitialUser        string     `json:"initial_user"`
	PublicHost         string     `json:"public_host"`
	HostKeyFingerprint string     `json:"host_key_fingerprint"`
	HostKeyType        string     `json:"host_key_type"`
	HostKey            string     `json:"host_key"` // authorized_keys line minus options
	RelaycatUser       string     `json:"relaycat_user"`
	OS                 string     `json:"os"`
	OSVersion          string     `json:"os_version"`
	Arch               string     `json:"arch"`
	Systemd            bool       `json:"systemd"`
	SudoConfirmed      bool       `json:"sudo_confirmed"`
	InitialIsRoot      bool       `json:"initial_is_root,omitempty"`
	Method             string     `json:"method"`
	ProxyPort          int        `json:"proxy_port"`
	ServerPSK          string     `json:"server_psk"`
	SSHPublicKey       string     `json:"ssh_public_key"`
	SSHKeyFingerprint  string     `json:"ssh_key_fingerprint"`
	Status             string     `json:"status"`
	SingBoxVersion     string     `json:"singbox_version"`
	ServiceStatus      string     `json:"service_status"`
	ConfigVersion      int        `json:"config_version"`
	LastDeployedAt     *time.Time `json:"last_deployed_at,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// SSHKey is the per-server RelayCat management credential. It is stored in a
// separate encrypted record from Server and never displayed in the UI.
type SSHKey struct {
	PrivateKeyPEM string    `json:"private_key_pem"`
	PublicKey     string    `json:"public_key"`
	Fingerprint   string    `json:"fingerprint"`
	CreatedAt     time.Time `json:"created_at"`
}

// Device is a user's client device.
type Device struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Type      string    `json:"type"`
	Notes     string    `json:"notes"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ExistingNode is a manually added, unmanaged Shadowsocks node. Its
// password is secret and only leaves the encrypted record during export.
type ExistingNode struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Method    string    `json:"method"`
	Password  string    `json:"password"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ExistingNodeView is the redacted API view for an unmanaged node.
type ExistingNodeView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	Method    string    `json:"method"`
	Managed   bool      `json:"managed"`
	Unmanaged bool      `json:"unmanaged"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Redacted strips the stored password and marks the node as unmanaged.
func (n ExistingNode) Redacted() ExistingNodeView {
	return ExistingNodeView{
		ID: n.ID, Name: n.Name, Host: n.Host, Port: n.Port, Method: n.Method,
		Managed: false, Unmanaged: true, CreatedAt: n.CreatedAt, UpdatedAt: n.UpdatedAt,
	}
}

// Credential grants one device access to one server via a unique SIP023 user
// name and a unique SS2022 PSK of the server's key length. PSK is secret.
type Credential struct {
	ID        string     `json:"id"`
	DeviceID  string     `json:"device_id"`
	ServerID  string     `json:"server_id"`
	UserName  string     `json:"user_name"`
	PSK       string     `json:"psk"`
	State     string     `json:"state"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// ConfigUser is a SIP023 user snapshot inside an encrypted config version.
type ConfigUser struct {
	CredentialID string `json:"credential_id"`
	DeviceID     string `json:"device_id"`
	UserName     string `json:"user_name"`
	PSK          string `json:"psk"`
}

// ConfigVersion is an encrypted snapshot of a successfully deployed proxy
// configuration. It contains secrets and must only be exposed after redaction.
type ConfigVersion struct {
	ID               string       `json:"id"`
	ServerID         string       `json:"server_id"`
	Version          int          `json:"version"`
	Status           string       `json:"status"` // deployed | failed
	Note             string       `json:"note,omitempty"`
	SingBoxVersion   string       `json:"singbox_version"`
	Method           string       `json:"method"`
	ProxyPort        int          `json:"proxy_port"`
	ServerPSK        string       `json:"server_psk"`
	Users            []ConfigUser `json:"users"`
	BackupID         string       `json:"backup_id,omitempty"`
	ServiceStatus    string       `json:"service_status,omitempty"`
	ProxyVerified    bool         `json:"proxy_verified"`
	ListenerVerified bool         `json:"listener_verified"`
	CreatedAt        time.Time    `json:"created_at"`
}

// ConfigVersionView is the redacted form returned by the API.
type ConfigVersionView struct {
	ID               string    `json:"id"`
	ServerID         string    `json:"server_id"`
	Version          int       `json:"version"`
	Status           string    `json:"status"`
	Note             string    `json:"note,omitempty"`
	SingBoxVersion   string    `json:"singbox_version"`
	Method           string    `json:"method"`
	ProxyPort        int       `json:"proxy_port"`
	UserCount        int       `json:"user_count"`
	BackupID         string    `json:"backup_id,omitempty"`
	ServiceStatus    string    `json:"service_status,omitempty"`
	ProxyVerified    bool      `json:"proxy_verified"`
	ListenerVerified bool      `json:"listener_verified"`
	CreatedAt        time.Time `json:"created_at"`
}

// Redacted returns the view without any PSK material.
func (v ConfigVersion) Redacted() ConfigVersionView {
	return ConfigVersionView{
		ID: v.ID, ServerID: v.ServerID, Version: v.Version, Status: v.Status, Note: v.Note,
		SingBoxVersion: v.SingBoxVersion, Method: v.Method, ProxyPort: v.ProxyPort,
		UserCount: len(v.Users), BackupID: v.BackupID, ServiceStatus: v.ServiceStatus,
		ProxyVerified: v.ProxyVerified, ListenerVerified: v.ListenerVerified, CreatedAt: v.CreatedAt,
	}
}

// SecuritySettings are non-secret local preferences stored in an encrypted record.
type SecuritySettings struct {
	AutoLockSeconds int       `json:"auto_lock_seconds"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// DefaultAutoLockSeconds is the idle auto-lock timeout (15 minutes).
const DefaultAutoLockSeconds = 900

// API/UI DTOs. These contain no secret material.

type ServerView struct {
	ID                 string     `json:"id"`
	Name               string     `json:"name"`
	Host               string     `json:"host"`
	Port               int        `json:"port"`
	PublicHost         string     `json:"public_host"`
	HostKeyFingerprint string     `json:"host_key_fingerprint"`
	HostKeyType        string     `json:"host_key_type"`
	RelaycatUser       string     `json:"relaycat_user"`
	OS                 string     `json:"os"`
	OSVersion          string     `json:"os_version"`
	Arch               string     `json:"arch"`
	Systemd            bool       `json:"systemd"`
	Method             string     `json:"method"`
	ProxyPort          int        `json:"proxy_port"`
	SSHPublicKey       string     `json:"ssh_public_key"`
	SSHKeyFingerprint  string     `json:"ssh_key_fingerprint"`
	Status             string     `json:"status"`
	SingBoxVersion     string     `json:"singbox_version"`
	ServiceStatus      string     `json:"service_status"`
	ConfigVersion      int        `json:"config_version"`
	LastDeployedAt     *time.Time `json:"last_deployed_at,omitempty"`
	LastError          string     `json:"last_error,omitempty"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// Redacted strips the server PSK and host key blob.
func (s Server) Redacted() ServerView {
	return ServerView{
		ID: s.ID, Name: s.Name, Host: s.Host, Port: s.Port, PublicHost: s.PublicHost,
		HostKeyFingerprint: s.HostKeyFingerprint, HostKeyType: s.HostKeyType,
		RelaycatUser: s.RelaycatUser, OS: s.OS, OSVersion: s.OSVersion, Arch: s.Arch,
		Systemd: s.Systemd, Method: s.Method, ProxyPort: s.ProxyPort,
		SSHPublicKey: s.SSHPublicKey, SSHKeyFingerprint: s.SSHKeyFingerprint,
		Status: s.Status, SingBoxVersion: s.SingBoxVersion, ServiceStatus: s.ServiceStatus,
		ConfigVersion: s.ConfigVersion, LastDeployedAt: s.LastDeployedAt, LastError: s.LastError,
		CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt,
	}
}

// CredentialView is the redacted credential list item.
type CredentialView struct {
	ID           string     `json:"id"`
	DeviceID     string     `json:"device_id"`
	DeviceName   string     `json:"device_name"`
	DeviceStatus string     `json:"device_status"`
	ServerID     string     `json:"server_id"`
	ServerName   string     `json:"server_name"`
	Method       string     `json:"method"`
	UserName     string     `json:"user_name"`
	State        string     `json:"state"`
	Effective    string     `json:"effective"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
	RotatedAt    *time.Time `json:"rotated_at,omitempty"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
}

// DeviceView includes grant summary counts.
type DeviceView struct {
	Device
	ActiveGrants int `json:"active_grants"`
	TotalGrants  int `json:"total_grants"`
}

// Task statuses.
const (
	TaskQueued    = "queued"
	TaskRunning   = "running"
	TaskSucceeded = "succeeded"
	TaskFailed    = "failed"
)

// TaskInfo is persisted as an encrypted record and returned by the API.
type TaskInfo struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Title        string         `json:"title"`
	ServerID     string         `json:"server_id,omitempty"`
	DeviceID     string         `json:"device_id,omitempty"`
	CredentialID string         `json:"credential_id,omitempty"`
	Action       string         `json:"action,omitempty"`
	Status       string         `json:"status"`
	Message      string         `json:"message,omitempty"`
	Error        string         `json:"error,omitempty"`
	RolledBack   bool           `json:"rolled_back"`
	Result       map[string]any `json:"result,omitempty"`
	CreatedAt    time.Time      `json:"created_at"`
	StartedAt    *time.Time     `json:"started_at,omitempty"`
	FinishedAt   *time.Time     `json:"finished_at,omitempty"`
}
