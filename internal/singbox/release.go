// Package singbox holds RelayCat's pinned sing-box release metadata, strict
// server-config generation/validation and safe archive extraction.
package singbox

import "fmt"

const (
	// PinnedVersion is the only sing-box version RelayCat installs in phase 1.
	// It is pinned in source and paired with SHA-256 digests of the official
	// release archives below.
	PinnedVersion = "1.14.9"
	// ReleaseBaseURL is the official SagerNet/sing-box GitHub release download.
	ReleaseBaseURL = "https://github.com/SagerNet/sing-box/releases/download"
	// MaxArchiveSize bounds downloaded release archives.
	MaxArchiveSize = 96 << 20
)

// ReleaseAsset describes one platform's official sing-box archive.
type ReleaseAsset struct {
	Version  string `json:"version"`
	Arch     string `json:"arch"`
	Filename string `json:"filename"`
	URL      string `json:"url"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

// pinnedReleases contains SHA-256 digests computed from the official v1.14.9
// release archives. Upstream does not publish separate checksum or signature
// files for this release, so RelayCat pins the digests in source. Updating the
// version requires updating these digests and reviewing the release.
var pinnedReleases = map[string]ReleaseAsset{
	"amd64": {
		Version:  PinnedVersion,
		Arch:     "amd64",
		Filename: "sing-box-1.14.9-linux-amd64.tar.gz",
		URL:      ReleaseBaseURL + "/v1.14.9/sing-box-1.14.9-linux-amd64.tar.gz",
		SHA256:   "24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33",
		Size:     32066841,
	},
	"arm64": {
		Version:  PinnedVersion,
		Arch:     "arm64",
		Filename: "sing-box-1.14.9-linux-arm64.tar.gz",
		URL:      ReleaseBaseURL + "/v1.14.9/sing-box-1.14.9-linux-arm64.tar.gz",
		SHA256:   "4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505",
		Size:     29467651,
	},
}

// PinnedReleases returns a copy of all pinned release assets.
func PinnedReleases() []ReleaseAsset {
	return []ReleaseAsset{pinnedReleases["amd64"], pinnedReleases["arm64"]}
}

// PinnedRelease returns the pinned archive for a Linux architecture.
func PinnedRelease(goarch string) (ReleaseAsset, error) {
	asset, ok := pinnedReleases[goarch]
	if !ok {
		return ReleaseAsset{}, fmt.Errorf("unsupported architecture %q: sing-box is only pinned for linux/amd64 and linux/arm64", goarch)
	}
	return asset, nil
}
