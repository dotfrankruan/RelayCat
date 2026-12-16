// Package bootstrap provisions RelayCat's restricted management account and
// root-owned helper on a server over the initial admin SSH session. The remote
// script is a static, audited template with base64-encoded artifacts; no
// user-supplied shell fragments are interpolated.
package bootstrap

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"relaycat/internal/crypto"
	"relaycat/internal/ssh"
)

const (
	RemotePath = "/usr/local/libexec/relaycat/relaycat-remote"
	HelperPath = "/usr/local/libexec/relaycat/relaycat-helper"
)

// ScriptInput contains validated, base64-safe inputs for the bootstrap script.
type ScriptInput struct {
	Arch       string
	PublicKey  string // authorized_keys line for the per-server ECDSA P-521 key
	BackupKey  []byte // 32-byte root-only remote backup key
	RemoteGzip []byte
	HelperGzip []byte
}

func wrap76(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out strings.Builder
	for len(s) > 0 {
		n := 76
		if len(s) < n {
			n = len(s)
		}
		out.WriteString(s[:n])
		out.WriteByte('\n')
		s = s[n:]
	}
	return out.String()
}

// BuildScript validates inputs and renders the idempotent bootstrap script.
func BuildScript(in ScriptInput) (string, error) {
	if in.Arch != "amd64" && in.Arch != "arm64" {
		return "", fmt.Errorf("unsupported architecture %q", in.Arch)
	}
	pub, err := sshmgr.ParseHostKey(in.PublicKey)
	if err != nil {
		return "", fmt.Errorf("invalid management public key: %w", err)
	}
	if pub.Type() != "ecdsa-sha2-nistp521" {
		return "", fmt.Errorf("management key must be ECDSA P-521, got %s", pub.Type())
	}
	if strings.ContainsAny(in.PublicKey, "\r\n") {
		return "", errors.New("public key must be a single line")
	}
	if err := sshmgr.EnsurePublicKeyLine(in.PublicKey); err != nil {
		return "", fmt.Errorf("invalid management public key: %w", err)
	}
	if len(in.BackupKey) != crypto.KeySize {
		return "", errors.New("backup key must be 32 bytes")
	}
	if len(in.RemoteGzip) == 0 || len(in.HelperGzip) == 0 {
		return "", errors.New("missing relaycat helper artifacts")
	}
	pubB64 := base64.StdEncoding.EncodeToString([]byte(in.PublicKey))
	backupB64 := base64.StdEncoding.EncodeToString(in.BackupKey)
	var b strings.Builder
	b.WriteString("#!/bin/bash\n")
	b.WriteString("set -euo pipefail\n")
	b.WriteString("umask 077\n")
	b.WriteString("export PATH=/usr/sbin:/usr/bin:/sbin:/bin\n")
	b.WriteString("if [ \"$(id -u)\" -ne 0 ]; then echo 'bootstrap must run as root' >&2; exit 1; fi\n")
	b.WriteString("for c in groupadd useradd usermod install systemctl base64 gzip visudo sudo sha256sum getent mktemp; do\n")
	b.WriteString("  command -v \"$c\" >/dev/null 2>&1 || { echo \"missing required command: $c\" >&2; exit 1; }\n")
	b.WriteString("done\n")
	b.WriteString(`# Refuse to touch a pre-existing relaycat account that RelayCat did not create.
if id relaycat >/dev/null 2>&1; then
  if [ ! -f /etc/relaycat/relaycat-owned.json ]; then
    echo "existing non-RelayCat 'relaycat' account detected; refusing to modify it" >&2
    exit 1
  fi
else
  useradd --system --create-home --home-dir /var/lib/relaycat --shell /bin/sh --user-group relaycat
fi
if ! getent group relaycat-sb >/dev/null 2>&1; then
  groupadd --system relaycat-sb
fi
if ! id relaycat-sb >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --gid relaycat-sb relaycat-sb
fi
# Lock password login for the RelayCat management account and keep a shell that
# can execute the forced command. Existing admin accounts are never modified.
usermod -L relaycat >/dev/null 2>&1 || true
if [ "$(getent passwd relaycat | cut -d: -f7)" != "/bin/sh" ]; then
  usermod -s /bin/sh relaycat
fi
install -d -m 0755 -o root -g root /usr/local/libexec/relaycat
install -d -m 0750 -o root -g relaycat-sb /etc/relaycat
install -d -m 0750 -o root -g relaycat-sb /etc/relaycat/sing-box
install -d -m 0750 -o relaycat -g relaycat /var/lib/relaycat
install -d -m 0700 -o root -g root /var/lib/relaycat/backups
install -d -m 0700 -o relaycat -g relaycat /var/lib/relaycat/.ssh
printf '%s\n' '{"managed_by":"relaycat","schema":1}' > /etc/relaycat/relaycat-owned.json
chown root:root /etc/relaycat/relaycat-owned.json
chmod 0644 /etc/relaycat/relaycat-owned.json
TMPDIR_RC="$(mktemp -d /root/relaycat-bootstrap.XXXXXX)"
trap 'rm -rf "$TMPDIR_RC"' EXIT
base64 -d <<'RC_REMOTE_B64' | gzip -dc > "$TMPDIR_RC/relaycat-remote"
`)
	b.WriteString(wrap76(in.RemoteGzip))
	b.WriteString("RC_REMOTE_B64\n")
	b.WriteString("base64 -d <<'RC_HELPER_B64' | gzip -dc > \"$TMPDIR_RC/relaycat-helper\"\n")
	b.WriteString(wrap76(in.HelperGzip))
	b.WriteString("RC_HELPER_B64\n")
	b.WriteString(`chmod 0755 "$TMPDIR_RC/relaycat-remote" "$TMPDIR_RC/relaycat-helper"
install -o root -g root -m 0755 "$TMPDIR_RC/relaycat-remote" /usr/local/libexec/relaycat/relaycat-remote
install -o root -g root -m 0755 "$TMPDIR_RC/relaycat-helper" /usr/local/libexec/relaycat/relaycat-helper
printf '%s' '`)
	b.WriteString(pubB64)
	b.WriteString(`' | base64 -d > "$TMPDIR_RC/pubkey"
printf '\n' >> "$TMPDIR_RC/pubkey"
if [ "$(wc -l < "$TMPDIR_RC/pubkey")" -ne 1 ]; then echo 'invalid public key line count' >&2; exit 1; fi
grep -Eq '^ecdsa-sha2-nistp521 ' "$TMPDIR_RC/pubkey" || { echo 'invalid management public key type' >&2; exit 1; }
{ printf '%s' 'restrict,command="/usr/local/libexec/relaycat/relaycat-remote" '; cat "$TMPDIR_RC/pubkey"; printf '\n'; } > "$TMPDIR_RC/authorized_keys"
install -o relaycat -g relaycat -m 0600 "$TMPDIR_RC/authorized_keys" /var/lib/relaycat/.ssh/authorized_keys
chown -R relaycat:relaycat /var/lib/relaycat/.ssh
if [ ! -s /etc/relaycat/backup.key ]; then
  printf '%s' '`)
	b.WriteString(backupB64)
	b.WriteString(`' | base64 -d > /etc/relaycat/backup.key
  chown root:root /etc/relaycat/backup.key
  chmod 0600 /etc/relaycat/backup.key
fi
if [ "$(stat -c '%s' /etc/relaycat/backup.key)" != "32" ]; then echo 'invalid backup key length' >&2; exit 1; fi
cat > "$TMPDIR_RC/sudoers" <<'RC_SUDOERS'
# RelayCat management account may execute ONLY the root-owned helper.
relaycat ALL=(root) NOPASSWD: /usr/local/libexec/relaycat/relaycat-helper
RC_SUDOERS
visudo -cf "$TMPDIR_RC/sudoers" >/dev/null
install -o root -g root -m 0440 "$TMPDIR_RC/sudoers" /etc/sudoers.d/relaycat
cat > "$TMPDIR_RC/relaycat-sing-box.service" <<'RC_UNIT'
[Unit]
Description=RelayCat managed sing-box proxy (Shadowsocks 2022)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=relaycat-sb
Group=relaycat-sb
ExecStart=/usr/local/libexec/relaycat/sing-box run -c /etc/relaycat/sing-box/config.json
Restart=on-failure
RestartSec=3s
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=true
LockPersonality=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
SystemCallFilter=@system-service
RestrictSUIDSGID=true
RemoveIPC=true
UMask=0077

[Install]
WantedBy=multi-user.target
RC_UNIT
install -o root -g root -m 0644 "$TMPDIR_RC/relaycat-sing-box.service" /etc/systemd/system/relaycat-sing-box.service
systemctl daemon-reload
echo RC_BOOTSTRAP_OK
`)
	return b.String(), nil
}
