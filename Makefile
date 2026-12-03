VERSION ?= 0.6.0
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
	rm -rf dist/macos
	mkdir -p dist/macos/newvpn.app/Contents/MacOS
	lipo -create dist/newvpn-client-darwin-amd64 dist/newvpn-client-darwin-arm64 -output dist/macos/newvpn.app/Contents/MacOS/newvpn
	cp build/darwin/Info.plist dist/macos/newvpn.app/Contents/Info.plist
	codesign --force --deep --sign - dist/macos/newvpn.app
	rm -f dist/newvpn-macos.zip
	ditto -c -k --keepParent dist/macos/newvpn.app dist/newvpn-macos.zip
	cd dist && shasum -a 256 newvpn-* > SHA256SUMS
