.PHONY: test build image bulwark docker-test bench
IMAGE ?= intake-tools:dev

# The pinned MCP Bulwark (DESIGN.md §5.1; v0.2.0). Spec 012 switches this to
# the signed release binary.
BULWARK_REPO ?= https://github.com/1337-llama/robust-mcp-bulwark
BULWARK_REF ?= 0ee8948746ee7525b394b6260ee0909abe37ac17

test:
	test -z "$$(gofmt -l cmd internal)"
	go vet ./...
	go test ./...

build:
	go build -trimpath -o bin/intake ./cmd/intake
	CGO_ENABLED=0 go build -trimpath -o bin/intake-analyze ./cmd/intake-analyze

# The sandbox helpers are static Linux binaries copied into intake-tools.
image:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-analyze ./cmd/intake-analyze
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-sinkhole ./cmd/intake-sinkhole
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-replay ./cmd/intake-replay
	docker build $(DOCKER_BUILD_FLAGS) -f images/intake-tools/Dockerfile -t $(IMAGE) .

# A static linux/amd64 Bulwark built from the pinned commit. Bulwark's
# go.mod selects its own Go toolchain (GOTOOLCHAIN=auto).
bulwark:
	test -d bin/bulwark-src/.git || git clone --filter=blob:none --no-checkout $(BULWARK_REPO) bin/bulwark-src
	git -C bin/bulwark-src fetch --depth 1 origin $(BULWARK_REF)
	git -C bin/bulwark-src checkout --detach $(BULWARK_REF)
	cd bin/bulwark-src && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOTOOLCHAIN=auto go build -trimpath -o ../linux-amd64/bulwark ./cmd/bulwark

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
