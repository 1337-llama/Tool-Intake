.PHONY: test build image bulwark docker-test bench
IMAGE ?= intake-tools:dev

# The pinned MCP Bulwark (DESIGN.md §5.1, §2.3): the signed v0.2.0 release.
# `make bulwark` downloads the linux/amd64 archive and checks it against
# these hashes; intake refuses any other binary (T-09). The release's
# checksums.txt is also signed keylessly; tools/verify-bulwark.sh checks that
# signature with cosign when cosign is installed (CI and the Action do).
BULWARK_VERSION ?= 0.2.0
BULWARK_ARCHIVE_SHA256 ?= c4580373ecb5166f64f03b26b5ec29958a9806113a21277e4b977cd2f4a46a16
BULWARK_BINARY_SHA256 ?= a124e39f8f576fd3980aa78b156dbe7c18cce611a9e535f47748c7fc77ff4eb2

test:
	test -z "$$(gofmt -l cmd internal)"
	go vet ./...
	go test ./...

build:
	CGO_ENABLED=0 go build -trimpath -o bin/intake ./cmd/intake
	CGO_ENABLED=0 go build -trimpath -o bin/intake-analyze ./cmd/intake-analyze

# The sandbox helpers are static Linux binaries copied into intake-tools.
image:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-analyze ./cmd/intake-analyze
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-sinkhole ./cmd/intake-sinkhole
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-replay ./cmd/intake-replay
	docker build $(DOCKER_BUILD_FLAGS) -f images/intake-tools/Dockerfile -t $(IMAGE) .

bulwark:
	BULWARK_VERSION=$(BULWARK_VERSION) BULWARK_ARCHIVE_SHA256=$(BULWARK_ARCHIVE_SHA256) BULWARK_BINARY_SHA256=$(BULWARK_BINARY_SHA256) tools/verify-bulwark.sh bin/linux-amd64

# Isolation and phase tests against a real Docker Engine (specs 004 to 006).
# Behind a TLS-intercepting proxy, set INTAKE_EXTRA_CA to its CA bundle.
docker-test: image bulwark
	INTAKE_DOCKER_TESTS=1 INTAKE_TOOLS_IMAGE=$(IMAGE) INTAKE_BULWARK=$(CURDIR)/bin/linux-amd64/bulwark go test -count=1 -run Docker -v ./...

# The lab corpus benchmark (spec 011, DESIGN.md §10.3): every fixture twice,
# rates with Wilson intervals, run times, and rerun stability.
BENCH_OUT ?= intake-bench/latest
bench: image bulwark
	rm -rf $(BENCH_OUT)
	INTAKE_TOOLS_IMAGE=$(IMAGE) go run ./cmd/intake bench --corpus lab/corpus --out $(BENCH_OUT) --bulwark $(CURDIR)/bin/linux-amd64/bulwark
