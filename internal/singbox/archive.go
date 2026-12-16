package singbox

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

const maxBinarySize = 200 << 20

// ExtractSingBoxBinary safely extracts exactly one regular file named
// "sing-box" from an official release tar.gz, rejecting links, traversal and
// oversized payloads. Nothing is executed.
func ExtractSingBoxBinary(r io.Reader) ([]byte, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("invalid gzip archive: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var binary []byte
	entries := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar entry: %w", err)
		}
		entries++
		if entries > 64 {
			return nil, errors.New("archive has too many entries")
		}
		name := hdr.Name
		if name == "" || strings.HasPrefix(name, "/") || strings.Contains(name, "\\") {
			return nil, fmt.Errorf("unsafe archive entry path %q", name)
		}
		clean := path.Clean(name)
		if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
			return nil, fmt.Errorf("unsafe archive entry path %q", name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir, tar.TypeXGlobalHeader, tar.TypeXHeader:
			continue
		case tar.TypeReg, tar.TypeRegA:
			if path.Base(clean) != "sing-box" {
				continue
			}
			if binary != nil {
				return nil, errors.New("archive contains multiple sing-box binaries")
			}
			if hdr.Size <= 0 || hdr.Size > maxBinarySize {
				return nil, fmt.Errorf("sing-box binary has invalid size %d", hdr.Size)
			}
			data, err := io.ReadAll(io.LimitReader(tr, maxBinarySize+1))
			if err != nil {
				return nil, fmt.Errorf("read sing-box binary: %w", err)
			}
			if int64(len(data)) != hdr.Size {
				return nil, errors.New("sing-box binary size mismatch")
			}
			binary = data
		default:
			return nil, fmt.Errorf("unsupported archive entry type %d for %q", hdr.Typeflag, name)
		}
	}
	if len(binary) == 0 {
		return nil, errors.New("archive does not contain a sing-box binary")
	}
	return binary, nil
}
