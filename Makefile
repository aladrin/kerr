.POSIX:
.PHONY: all build check fmt tidy hooks install uninstall clean help

GO      ?= go
GOFMT   ?= gofmt
INSTALL ?= install
PREFIX  ?= /usr/local
SBINDIR ?= $(PREFIX)/sbin
BINARY  ?= kerr
LDFLAGS ?= -s -w
GOFLAGS ?=

all: build

build:
	@TARGET_OS="$(GOOS)"; \ if [ -z "$$TARGET_OS" ]; then TARGET_OS="$$($(GO) env GOOS)"; fi; \
	TARGET_ARCH="$(GOARCH)"; \
	if [ -z "$$TARGET_ARCH" ]; then TARGET_ARCH="$$($(GO) env GOARCH)"; fi; \ case "$$TARGET_OS" in \
		openbsd|linux) ;; \
		*) echo "Unsupported target GOOS=$$TARGET_OS (supported: openbsd, linux)" >&2; exit 1 ;; \ esac; \ if [ -d .git ] && [ -d .githooks ] && command -v git >/dev/null 2>&1; then \ 	CUR_HOOKS="$$(git config --local --get core.hooksPath 2>/dev/null || true)"; \
		if [ "$$CUR_HOOKS" != ".githooks" ]; then \ 		git config --local core.hooksPath .githooks 2>/dev/null \vert{}\vert{} true; \ 	fi; \ fi; \ KERR_VER="unknown"; \ if [ -f VERSION ]; then KERR_VER="$$(tr -d ' \t\r\n' < VERSION)"; fi; \
	echo "Building $(BINARY) v$$KERR_VER ($$TARGET_OS/$$TARGET_ARCH, CGO_ENABLED=0)..."; \
	GOOS="$$TARGET_OS" GOARCH="$$TARGET_ARCH" CGO_ENABLED=0 \
		$(GO) build -trimpath$(GOFLAGS) -ldflags="$(LDFLAGS)" -o "$(BINARY)" .; \
	chmod 0755 "$(BINARY)"; \
	echo "Build complete: ./$(BINARY) v$$KERR_VER ($$TARGET_OS/$$TARGET_ARCH)"

check:
	@echo "[1/4] Checking formatting ($(GOFMT) -l .)..." @UNFMT="$$($(GOFMT) -l .)"; \
	if [ -n "$$UNFMT" ]; then \ 	echo "Unformatted Go files (run 'make fmt'):" >&2; \ 	printf '\%s\n' "$$UNFMT" >&2; \
		exit 1; \
	fi
	@echo "[2/4] Running go vet (linux/amd64)..."
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) vet$(GOFLAGS) ./...
	@echo "[3/4] Running go vet (openbsd/amd64)..."
	GOOS=openbsd GOARCH=amd64 CGO_ENABLED=0 $(GO) vet$(GOFLAGS) ./...
	@echo "[4/4] Running go test..."
	CGO_ENABLED=0 $(GO) test$(GOFLAGS) ./...

fmt:
	$(GOFMT) -w .

tidy:
	$(GO) mod tidy

hooks:
	git config --local core.hooksPath .githooks

install:
	@if [ ! -f "$(BINARY)" ]; then \
		$(MAKE) build; \
	fi
	$(INSTALL) -d -m 0755 "$(DESTDIR)$(SBINDIR)"
	$(INSTALL) -m 0755 "$(BINARY)" "$(DESTDIR)$(SBINDIR)/$(BINARY)"

uninstall:
	rm -f "$(DESTDIR)$(SBINDIR)/$(BINARY)"

clean:
	rm -f "$(BINARY)"

help:
	@printf '%s\n' \
		"Usage: make [target] [GOOS=openbsd|linux] [GOARCH=amd64|arm64|mips64] [PREFIX=/usr/local] [DESTDIR=...]" \
		"" \
		"Targets:" \
		"  all, build  Compile static $(BINARY) binary (default)" \
		"  check       Verify gofmt, cross-OS go vet (linux & openbsd), and go test" \
		"  fmt         Format Go sources in place with gofmt" \
		"  tidy        Synchronize go.mod and go.sum via go mod tidy" \
		"  hooks       Configure Git core.hooksPath = .githooks" \
		"  install     Install $(BINARY) to \$$(DESTDIR)\$$(SBINDIR)/$(BINARY)" \
		"  uninstall   Remove \$$(DESTDIR)\$$(SBINDIR)/$(BINARY)" \
		"  clean       Remove compiled $(BINARY) binary"
