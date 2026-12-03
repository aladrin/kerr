.POSIX:
.PHONY: all build check fmt tidy hooks install uninstall clean help

GO      ?= go
GOFMT   ?= gofmt
INSTALL ?= install
PREFIX  ?= /usr/local
SBINDIR ?= $(PREFIX)/sbin
BINARY  ?= kerr
LDFLAGS ?= -s -w

all: build

build:
	-@if [ -d .git ] && [ -d .githooks ]; then git config --local core.hooksPath .githooks 2>/dev/null; fi
	GOOS="$(GOOS)" GOARCH="$(GOARCH)" GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" build -trimpath -ldflags="$(LDFLAGS)" -o "$(BINARY)" .
	chmod 0755 "$(BINARY)"

check:
	@echo "[1/8] Checking formatting (gofmt -l .)..."
	@if "$(GOFMT)" -l . | grep -q .; then echo "Unformatted Go files (run 'make fmt'):" >&2; "$(GOFMT)" -l . >&2; exit 1; fi
	@echo "[2/8] Running go vet (linux/amd64)..."
	GOOS=linux GOARCH=amd64 GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" vet ./...
	@echo "[3/8] Running go vet (openbsd/amd64)..."
	GOOS=openbsd GOARCH=amd64 GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" vet ./...
	@echo "[4/8] Running go vet (freebsd/amd64)..."
	GOOS=freebsd GOARCH=amd64 GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" vet ./...
	@echo "[5/8] Running go vet (netbsd/amd64)..."
	GOOS=netbsd GOARCH=amd64 GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" vet ./...
	@echo "[6/8] Running go vet (dragonfly/amd64)..."
	GOOS=dragonfly GOARCH=amd64 GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" vet ./...
	@echo "[7/8] Running go vet (illumos/amd64)..."
	GOOS=illumos GOARCH=amd64 GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" vet ./...
	@echo "[8/8] Running go test..."
	GOFLAGS="$(GOFLAGS)" CGO_ENABLED=0 "$(GO)" test ./...

fmt:
	"$(GOFMT)" -w .

tidy:
	"$(GO)" mod tidy

hooks:
	git config --local core.hooksPath .githooks

install:
	@if [ ! -f "$(BINARY)" ]; then "$(MAKE)" build; fi
	"$(INSTALL)" -d -m 0755 "$(DESTDIR)$(SBINDIR)"
	"$(INSTALL)" -m 0755 "$(BINARY)" "$(DESTDIR)$(SBINDIR)/$(BINARY)"

uninstall:
	rm -f "$(DESTDIR)$(SBINDIR)/$(BINARY)"

clean:
	rm -f "$(BINARY)"

help:
	@echo "Usage: make [target] [GOOS=openbsd|freebsd|netbsd|dragonfly|illumos|linux] [GOARCH=amd64|arm64|mips64] [PREFIX=/usr/local] [DESTDIR=...]"
	@echo ""
	@echo "Targets:"
	@echo "  all, build  Compile static kerr binary (default)"
	@echo "  check       Verify gofmt, 6-OS go vet (linux, openbsd, freebsd, netbsd, dragonfly, illumos), and go test"
	@echo "  fmt         Format Go sources in place with gofmt"
	@echo "  tidy        Synchronize go.mod and go.sum via go mod tidy"
	@echo "  hooks       Configure Git core.hooksPath = .githooks"
	@echo "  install     Install kerr to DESTDIR/SBINDIR/kerr"
	@echo "  uninstall   Remove DESTDIR/SBINDIR/kerr"
	@echo "  clean       Remove compiled kerr binary"
