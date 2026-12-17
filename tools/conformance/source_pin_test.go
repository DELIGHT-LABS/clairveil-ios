package conformance

import (
	"os"
	"testing"

	"golang.org/x/mod/modfile"
)

const (
	moduleFile            = "go.mod"
	clairveilModulePath   = "github.com/DELIGHT-LABS/clairveil"
	repositoryURLScheme   = "https://"
	pinnedSourceCommitHex = "fad307abddd0daa1c880f2e423668f5c58a0e578"
)

func linkedClairveilVersion(t *testing.T) string {
	t.Helper()
	payload, err := os.ReadFile(moduleFile)
	if err != nil {
		t.Fatalf("read %s: %v", moduleFile, err)
	}
	parsed, err := modfile.Parse(moduleFile, payload, nil)
	if err != nil {
		t.Fatalf("parse %s: %v", moduleFile, err)
	}
	for _, replacement := range parsed.Replace {
		if replacement.Old.Path == clairveilModulePath {
			t.Fatalf("%s must not be replaced", clairveilModulePath)
		}
	}
	for _, requirement := range parsed.Require {
		if requirement.Mod.Path == clairveilModulePath {
			return requirement.Mod.Version
		}
	}
	t.Fatalf("%s does not require %s", moduleFile, clairveilModulePath)
	return ""
}

func assertSourcePin(t *testing.T, pin sourcePin) {
	t.Helper()
	if version := linkedClairveilVersion(t); pin.Tag != version {
		t.Errorf("source tag: fixture %q, linked go module %q", pin.Tag, version)
	}
	if pin.Repository != repositoryURLScheme+clairveilModulePath {
		t.Errorf("source repository: fixture %q, linked go module %q", pin.Repository, clairveilModulePath)
	}
}

func pinnedSource(t *testing.T) sourcePin {
	t.Helper()
	return sourcePin{Commit: pinnedSourceCommitHex, Repository: repositoryURLScheme + clairveilModulePath, Tag: linkedClairveilVersion(t)}
}
