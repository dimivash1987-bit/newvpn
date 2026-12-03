VERSION ?= 0.2.0
LDFLAGS := -s -w -X newvpn/internal/version.Version=$(VERSION)

.PHONY: test build

test:
	go test ./...

build:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-server-linux-amd64 ./cmd/newvpn-server
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-server-linux-arm64 ./cmd/newvpn-server
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-client-linux-amd64 ./cmd/newvpn-client
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-client-linux-arm64 ./cmd/newvpn-client
	CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-client-darwin-amd64 ./cmd/newvpn-client
	CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-client-darwin-arm64 ./cmd/newvpn-client
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-client-windows-amd64.exe ./cmd/newvpn-client
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags "$(LDFLAGS)" -o dist/newvpn-client-windows-arm64.exe ./cmd/newvpn-client
	cd dist && shasum -a 256 newvpn-* > SHA256SUMS
