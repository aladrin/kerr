//go:build openbsd || linux || freebsd || netbsd || dragonfly || illumos || plan9

package main

import (
	_ "embed"
	"fmt"
	"runtime"
	"strings"
)

//go:embed VERSION
var rawEmbeddedVersion string

const RepoURL = "https://github.com/aladrin/kerr"

// Version returns the semantic version string embedded from VERSION at compile time.
func Version() string {
	v := strings.TrimSpace(rawEmbeddedVersion)
	if v == "" {
		return "0.0.0-dev"
	}
	return v
}

// PlatformArch returns the compiled OS/architecture pair (e.g. "openbsd/amd64").
func PlatformArch() string {
	return runtime.GOOS + "/" + runtime.GOARCH
}

// VersionBanner formats the single-line CLI version output.
func VersionBanner() string {
	return fmt.Sprintf("kerr %s (%s)", Version(), PlatformArch())
}
