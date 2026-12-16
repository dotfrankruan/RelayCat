package singbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"relaycat/internal/ss2022"
)

const (
	ServerInboundTag = "relaycat-ss"
	MaxUsers         = 256
	MinProxyPort     = 1024
	MaxProxyPort     = 65535
)

// LogConfig is the only supported log block.
type LogConfig struct {
	Level     string `json:"level"`
	Timestamp bool   `json:"timestamp"`
}

// User is a SIP023 multi-user entry.
type User struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

// Inbound is RelayCat's single Shadowsocks 2022 inbound.
type Inbound struct {
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Listen     string `json:"listen"`
	ListenPort int    `json:"listen_port"`
	Method     string `json:"method"`
	Password   string `json:"password"`
	Users      []User `json:"users"`
}

// Outbound is restricted to a direct outbound.
type Outbound struct {
	Type string `json:"type"`
	Tag  string `json:"tag"`
}

// ServerConfig is the complete, strictly allowlisted sing-box server config.
type ServerConfig struct {
	Log       LogConfig  `json:"log"`
	Inbounds  []Inbound  `json:"inbounds"`
	Outbounds []Outbound `json:"outbounds"`
}

// CredentialSpec is an active device credential to include as a SIP023 user.
type CredentialSpec struct {
	UserName string
	PSK      string
}

// ServerSpec is the desired RelayCat-managed proxy state for one server.
type ServerSpec struct {
	Method      string
	ProxyPort   int
	ServerPSK   string
	Credentials []CredentialSpec
}

// ValidateProxyPort enforces the unprivileged, non-default web port policy.
func ValidateProxyPort(port int) error {
	if port < MinProxyPort || port > MaxProxyPort {
		return fmt.Errorf("proxy port must be in %d..%d (ports below 1024 and default web ports 80/443 are not used)", MinProxyPort, MaxProxyPort)
	}
	if port == 80 || port == 443 {
		return errors.New("proxy port 80/443 is not allowed")
	}
	return nil
}

// BuildServerConfig creates the only server configuration shape RelayCat
// deploys. Credentials are sorted by name so the same state yields identical bytes.
func BuildServerConfig(spec ServerSpec) (*ServerConfig, error) {
	if !ss2022.SupportedMethod(spec.Method) {
		return nil, fmt.Errorf("unsupported method %q", spec.Method)
	}
	if err := ss2022.ValidateKey(spec.Method, spec.ServerPSK); err != nil {
		return nil, fmt.Errorf("invalid server PSK: %w", err)
	}
	if err := ValidateProxyPort(spec.ProxyPort); err != nil {
		return nil, err
	}
	if len(spec.Credentials) > MaxUsers {
		return nil, fmt.Errorf("too many users: %d > %d", len(spec.Credentials), MaxUsers)
	}
	seenNames := map[string]bool{}
	seenKeys := map[string]bool{}
	users := make([]User, 0, len(spec.Credentials))
	for _, c := range spec.Credentials {
		if err := ss2022.ValidateUserName(c.UserName); err != nil {
			return nil, fmt.Errorf("invalid user name %q: %w", c.UserName, err)
		}
		if err := ss2022.ValidateKey(spec.Method, c.PSK); err != nil {
			return nil, fmt.Errorf("invalid PSK for user %q: %w", c.UserName, err)
		}
		if c.PSK == spec.ServerPSK {
			return nil, fmt.Errorf("user %q reuses the server PSK", c.UserName)
		}
		if seenNames[c.UserName] {
			return nil, fmt.Errorf("duplicate user name %q", c.UserName)
		}
		if seenKeys[c.PSK] {
			return nil, fmt.Errorf("duplicate PSK for user %q", c.UserName)
		}
		seenNames[c.UserName] = true
		seenKeys[c.PSK] = true
		users = append(users, User{Name: c.UserName, Password: c.PSK})
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Name < users[j].Name })
	return &ServerConfig{
		Log: LogConfig{Level: "warn", Timestamp: true},
		Inbounds: []Inbound{{
			Type:       "shadowsocks",
			Tag:        ServerInboundTag,
			Listen:     "::",
			ListenPort: spec.ProxyPort,
			Method:     spec.Method,
			Password:   spec.ServerPSK,
			Users:      users,
		}},
		Outbounds: []Outbound{{Type: "direct", Tag: "direct"}},
	}, nil
}

// MarshalServerConfig returns canonical indented JSON with a trailing newline.
func MarshalServerConfig(cfg *ServerConfig) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("nil config")
	}
	if cfg.Inbounds[0].Users == nil {
		cfg.Inbounds[0].Users = []User{}
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ParseServerConfig strictly decodes and validates a RelayCat sing-box config.
// Unknown fields, extra inbounds, non-SS2022 methods, arbitrary tags/listen
// addresses and malformed keys are all rejected.
func ParseServerConfig(raw []byte) (*ServerConfig, error) {
	if len(raw) == 0 {
		return nil, errors.New("empty config")
	}
	if len(raw) > 512<<10 {
		return nil, errors.New("config too large")
	}
	var cfg ServerConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("invalid server config JSON: %w", err)
	}
	// Reject trailing data or a second JSON document.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid server config JSON: trailing data")
	}
	if err := ValidateServerConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidateServerConfig enforces the RelayCat allowlist on a parsed config.
func ValidateServerConfig(cfg *ServerConfig) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	switch cfg.Log.Level {
	case "warn", "error", "info":
	default:
		return fmt.Errorf("unsupported log level %q", cfg.Log.Level)
	}
	if len(cfg.Inbounds) != 1 {
		return fmt.Errorf("exactly one inbound is allowed, got %d", len(cfg.Inbounds))
	}
	in := cfg.Inbounds[0]
	if in.Type != "shadowsocks" {
		return fmt.Errorf("unsupported inbound type %q (only shadowsocks is allowed)", in.Type)
	}
	if in.Tag != ServerInboundTag {
		return fmt.Errorf("inbound tag must be %q", ServerInboundTag)
	}
	if in.Listen != "::" {
		return fmt.Errorf("inbound listen address must be \"::\"")
	}
	if err := ValidateProxyPort(in.ListenPort); err != nil {
		return err
	}
	if !ss2022.SupportedMethod(in.Method) {
		return fmt.Errorf("unsupported method %q (only the two SS2022 AES methods are allowed)", in.Method)
	}
	if err := ss2022.ValidateKey(in.Method, in.Password); err != nil {
		return fmt.Errorf("invalid server PSK: %w", err)
	}
	if len(in.Users) > MaxUsers {
		return fmt.Errorf("too many users: %d", len(in.Users))
	}
	seenNames := map[string]bool{}
	seenKeys := map[string]bool{in.Password: true}
	for _, u := range in.Users {
		if err := ss2022.ValidateUserName(u.Name); err != nil {
			return fmt.Errorf("invalid user name: %w", err)
		}
		if err := ss2022.ValidateKey(in.Method, u.Password); err != nil {
			return fmt.Errorf("invalid PSK for user %q: %w", u.Name, err)
		}
		if seenNames[u.Name] {
			return fmt.Errorf("duplicate user name %q", u.Name)
		}
		if seenKeys[u.Password] {
			return fmt.Errorf("duplicate PSK for user %q", u.Name)
		}
		seenNames[u.Name] = true
		seenKeys[u.Password] = true
	}
	if len(cfg.Outbounds) != 1 || cfg.Outbounds[0].Type != "direct" || cfg.Outbounds[0].Tag != "direct" {
		return errors.New("exactly one direct outbound with tag \"direct\" is required")
	}
	return nil
}

// Secrets returns all PSK strings in the config for output redaction.
func (c *ServerConfig) Secrets() []string {
	var out []string
	for _, in := range c.Inbounds {
		if in.Password != "" {
			out = append(out, in.Password)
		}
		for _, u := range in.Users {
			if u.Password != "" {
				out = append(out, u.Password)
			}
		}
	}
	return out
}

// Summary is non-secret metadata about a running config.
type Summary struct {
	Method string `json:"method,omitempty"`
	Port   int    `json:"port,omitempty"`
	Users  int    `json:"users"`
	Valid  bool   `json:"valid"`
}

// Summarize extracts non-secret fields without returning any key material.
func Summarize(raw []byte) Summary {
	cfg, err := ParseServerConfig(raw)
	if err != nil {
		return Summary{}
	}
	in := cfg.Inbounds[0]
	return Summary{Method: in.Method, Port: in.ListenPort, Users: len(in.Users), Valid: true}
}

// SanitizeOutput removes secret values from tool output and truncates it.
func SanitizeOutput(out []byte, secrets []string) string {
	s := strings.ToValidUTF8(string(out), "?")
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "[REDACTED]")
		}
	}
	s = strings.TrimSpace(s)
	if len(s) > 600 {
		s = s[:600] + "…"
	}
	return s
}
