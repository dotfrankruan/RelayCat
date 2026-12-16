// Package sshmgr implements RelayCat's SSH transport: system SSH Agent initial
// authentication, explicit host-key confirmation with fixed-key verification
// (never InsecureIgnoreHostKey), per-server ECDSA P-521 management keys, and
// forced-command remote execution over the existing SSH service.
package sshmgr

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

var (
	ErrInvalidHost     = errors.New("invalid host")
	ErrInvalidPort     = errors.New("invalid port")
	ErrInvalidUsername = errors.New("invalid ssh username")
	hostLabelRe        = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	usernameRe         = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// ValidateHost accepts a DNS hostname or IP address literal, rejecting shell
// metacharacters, whitespace, URL syntax, brackets and traversal-like values.
func ValidateHost(host string) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("%w: length must be 1..253", ErrInvalidHost)
	}
	if strings.TrimSpace(host) != host || strings.ContainsAny(host, " \t\r\n/@#?&;|`$(){}[]<>\\'\"%") {
		return fmt.Errorf("%w: contains forbidden characters", ErrInvalidHost)
	}
	if ip := net.ParseIP(host); ip != nil {
		return nil
	}
	if strings.HasPrefix(host, "-") || strings.HasSuffix(host, ".") {
		return fmt.Errorf("%w: invalid hostname", ErrInvalidHost)
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !hostLabelRe.MatchString(label) {
			return fmt.Errorf("%w: invalid hostname label", ErrInvalidHost)
		}
	}
	return nil
}

// ValidatePort checks a TCP/UDP port range.
func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("%w: port must be 1..65535", ErrInvalidPort)
	}
	return nil
}

// ValidateUsername accepts conservative POSIX login names used for the initial
// admin account. RelayCat never creates the initial account.
func ValidateUsername(user string) error {
	if !usernameRe.MatchString(user) {
		return fmt.Errorf("%w: must match [a-z_][a-z0-9_-]{0,31}", ErrInvalidUsername)
	}
	return nil
}

// HostPort formats host and port for net.Dial, adding IPv6 brackets as needed.
func HostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
