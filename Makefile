.PHONY: test build
test:
	test -z "$$(gofmt -l .)"
	go vet ./...
	go test ./...
build:
	go build -trimpath -o bin/intake ./cmd/intake
	CGO_ENABLED=0 go build -trimpath -o bin/intake-analyze ./cmd/intake-analyze
