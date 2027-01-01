# anyproxy - enterprise build/dev Makefile
APP := anyproxy
PKG := ./cmd/anyproxy
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
OUT ?= dist

.PHONY: all build build-ui test vet fmt lint clean run build-all install uninstall

all: fmt vet test build

build: build-ui
	@mkdir -p $(OUT)
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(OUT)/$(APP) $(PKG)

build-ui:
	cd web && npm install --no-audit --no-fund && npm run build

build-all:
	bash scripts/build.sh all

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w .

lint:
	@command -v golangci-lint >/dev/null 2>&1 && golangci-lint run ./... || echo "golangci-lint not installed, skipping"

run: build
	./$(OUT)/$(APP) -config config.json

install:
	bash scripts/install.sh

uninstall:
	@case "$$(uname -s)" in MINGW*|MSYS*|CYGWIN*) exe=dist/$(APP)-windows-amd64.exe;; Darwin) exe=dist/$(APP)-darwin-$$(uname -m | sed 's/x86_64/amd64/;s/arm64/arm64/');; *) exe=dist/$(APP)-linux-$$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/');; esac; \
	$$exe -service uninstall -config "$(CURDIR)/config.json"

clean:
	rm -rf $(OUT) config.json
