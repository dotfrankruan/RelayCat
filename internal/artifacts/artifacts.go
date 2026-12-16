// Package artifacts embeds the pre-built static Linux helper/remote binaries
// that RelayCat uploads during server bootstrap. `make artifacts` rebuilds
// them from cmd/relaycat-helper and cmd/relaycat-remote.
package artifacts

import (
	"embed"
	"fmt"
)

//go:embed bin/linux_amd64/relaycat-helper.gz bin/linux_amd64/relaycat-remote.gz bin/linux_arm64/relaycat-helper.gz bin/linux_arm64/relaycat-remote.gz
var files embed.FS

// Archive contains the gzip-compressed static binaries for one architecture.
type Archive struct {
	Arch       string
	HelperGzip []byte
	RemoteGzip []byte
}

// Get returns embedded artifacts for linux/amd64 or linux/arm64.
func Get(arch string) (Archive, error) {
	if arch != "amd64" && arch != "arm64" {
		return Archive{}, fmt.Errorf("no embedded artifacts for architecture %q", arch)
	}
	helper, err := files.ReadFile(fmt.Sprintf("bin/linux_%s/relaycat-helper.gz", arch))
	if err != nil {
		return Archive{}, fmt.Errorf("read embedded helper: %w", err)
	}
	remote, err := files.ReadFile(fmt.Sprintf("bin/linux_%s/relaycat-remote.gz", arch))
	if err != nil {
		return Archive{}, fmt.Errorf("read embedded remote: %w", err)
	}
	return Archive{Arch: arch, HelperGzip: helper, RemoteGzip: remote}, nil
}
