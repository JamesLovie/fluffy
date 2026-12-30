VERSION ?= 0.1.0-dev
LDFLAGS = -s -w -X main.version=$(VERSION)

.PHONY: build test firewall-test dist
build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o fluffy ./cmd/fluffy

test:
	go vet ./...
	go test ./...

# Linux only, needs sudo. Uses throwaway networks, not this machine's firewall.
firewall-test:
	./scripts/test-firewall.sh

dist:
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/fluffy-darwin-arm64 ./cmd/fluffy
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/fluffy-darwin-amd64 ./cmd/fluffy
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/fluffy-linux-arm64 ./cmd/fluffy
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/fluffy-linux-amd64 ./cmd/fluffy
