.PHONY: test build image docker-test
IMAGE ?= intake-tools:dev

test:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test ./...

build:
	go build -trimpath -o bin/intake ./cmd/intake
	CGO_ENABLED=0 go build -trimpath -o bin/intake-analyze ./cmd/intake-analyze

# The sandbox helpers are static Linux binaries copied into intake-tools.
image:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-analyze ./cmd/intake-analyze
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o bin/linux-amd64/intake-sinkhole ./cmd/intake-sinkhole
	docker build $(DOCKER_BUILD_FLAGS) -f images/intake-tools/Dockerfile -t $(IMAGE) .

# Isolation tests against a real Docker Engine (specs 004 and 005; set INTAKE_EXTRA_CA behind a TLS-intercepting proxy).
docker-test: image
	INTAKE_DOCKER_TESTS=1 INTAKE_TOOLS_IMAGE=$(IMAGE) go test -count=1 -run Docker -v ./...
