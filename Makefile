SHELL := /bin/bash
VERSION ?= 0.1.0-dev
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
ARTIFACT_DIR := internal/artifacts/bin

.PHONY: all artifacts build build-linux test race vet fuzz clean

all: build

# Rebuild the static Linux helper/remote binaries embedded into RelayCat.
artifacts:
	@mkdir -p $(ARTIFACT_DIR)/linux_amd64 $(ARTIFACT_DIR)/linux_arm64
	@for arch in amd64 arm64; do \
	  echo "building helper/remote for linux/$$arch"; \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o /tmp/relaycat-helper-$$arch ./cmd/relaycat-helper || exit 1; \
	  CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o /tmp/relaycat-remote-$$arch ./cmd/relaycat-remote || exit 1; \
	  gzip -n -9 -c /tmp/relaycat-helper-$$arch > $(ARTIFACT_DIR)/linux_$$arch/relaycat-helper.gz || exit 1; \
	  gzip -n -9 -c /tmp/relaycat-remote-$$arch > $(ARTIFACT_DIR)/linux_$$arch/relaycat-remote.gz || exit 1; \
	  rm -f /tmp/relaycat-helper-$$arch /tmp/relaycat-remote-$$arch; \
	done

# Build for the current platform (CGO enabled on macOS for the Secure Enclave slot).
build: artifacts
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/relaycat ./cmd/relaycat

# Fully static Linux build (Secure Enclave slot honestly reports unavailable).
build-linux: artifacts
	@mkdir -p bin
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/relaycat-linux-amd64 ./cmd/relaycat
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/relaycat-linux-arm64 ./cmd/relaycat

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

fuzz:
	go test -run=^$$ -fuzz=FuzzDecrypt -fuzztime=10s ./internal/crypto
	go test -run=^$$ -fuzz=FuzzValidateKey -fuzztime=10s ./internal/ss2022
	go test -run=^$$ -fuzz=FuzzParseCompositePassword -fuzztime=10s ./internal/ss2022
	go test -run=^$$ -fuzz=FuzzParseServerConfig -fuzztime=10s ./internal/singbox
	go test -run=^$$ -fuzz=FuzzDecodeRequest -fuzztime=10s ./internal/protocol
	go test -run=^$$ -fuzz=FuzzDecodeParams -fuzztime=10s ./internal/protocol
	go test -run=^$$ -fuzz=FuzzParseSSURI -fuzztime=10s ./internal/export

clean:
	rm -rf bin
