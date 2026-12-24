package conformance

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const (
	conformanceSourceFixture = "conformance-source.json"
	auditFieldTestdataDir    = "x/privacy/crypto/auditfield/testdata"
	auditFieldCopyPattern    = "final_*.json"
	upstreamFixturePattern   = "*.json"
)

type conformanceSource struct {
	sourcePin
	UpstreamDirectory string            `json:"upstream_directory"`
	SHA256            map[string]string `json:"sha256"`
	NotCopied         map[string]string `json:"not_copied"`
}

func linkedClairveilDirectory(t *testing.T) string {
	t.Helper()
	output, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", clairveilModulePath).Output()
	if err != nil {
		t.Fatalf("locate %s: %v", clairveilModulePath, err)
	}
	directory := strings.TrimSpace(string(output))
	if directory == "" {
		t.Fatalf("%s has no module directory", clairveilModulePath)
	}
	return directory
}

func assertByteCopy(t *testing.T, copied string, upstream string) {
	t.Helper()
	copiedBytes, err := os.ReadFile(copied)
	if err != nil {
		t.Fatalf("read copy %s: %v", copied, err)
	}
	upstreamBytes, err := os.ReadFile(upstream)
	if err != nil {
		t.Fatalf("read upstream %s: %v", upstream, err)
	}
	if !bytes.Equal(copiedBytes, upstreamBytes) {
		t.Errorf("%s differs from %s", copied, upstream)
	}
}

func TestOfficialConformanceCopiesMatchTheLinkedModule(t *testing.T) {
	var source conformanceSource
	readFixture(t, filepath.Join(v061FixtureDir, conformanceSourceFixture), &source)
	assertSourcePin(t, source.sourcePin)
	upstream := filepath.Join(linkedClairveilDirectory(t), source.UpstreamDirectory)
	names := make([]string, 0, len(source.SHA256))
	for name := range source.SHA256 {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			assertByteCopy(t, filepath.Join(fixtureRoot, name), filepath.Join(upstream, name))
		})
	}
}

func TestEveryUpstreamConformanceFileIsCopiedOrExcludedWithAReason(t *testing.T) {
	var source conformanceSource
	readFixture(t, filepath.Join(v061FixtureDir, conformanceSourceFixture), &source)
	upstream, err := filepath.Glob(filepath.Join(linkedClairveilDirectory(t), source.UpstreamDirectory, upstreamFixturePattern))
	if err != nil {
		t.Fatalf("list upstream conformance files: %v", err)
	}
	if len(upstream) == 0 {
		t.Fatalf("no %s files under %s", upstreamFixturePattern, source.UpstreamDirectory)
	}
	listed := make(map[string]bool, len(upstream))
	for _, location := range upstream {
		name := filepath.Base(location)
		listed[name] = true
		_, copied := source.SHA256[name]
		reason, excluded := source.NotCopied[name]
		switch {
		case copied && excluded:
			t.Errorf("%s is both copied and excluded", name)
		case !copied && !excluded:
			t.Errorf("%s is neither copied nor excluded", name)
		case excluded && strings.TrimSpace(reason) == "":
			t.Errorf("%s is excluded without a reason", name)
		}
	}
	for name := range source.NotCopied {
		if !listed[name] {
			t.Errorf("%s is excluded but not upstream", name)
		}
	}
}

func TestAuditFieldTranscriptCopiesMatchTheLinkedModule(t *testing.T) {
	copies, err := filepath.Glob(filepath.Join(fixtureRoot, v061FixtureDir, auditFixtureDir, auditFieldCopyPattern))
	if err != nil {
		t.Fatalf("list audit-field copies: %v", err)
	}
	if len(copies) == 0 {
		t.Fatalf("no %s copies under %s", auditFieldCopyPattern, auditFixtureDir)
	}
	upstream := filepath.Join(linkedClairveilDirectory(t), auditFieldTestdataDir)
	for _, copied := range copies {
		t.Run(filepath.Base(copied), func(t *testing.T) {
			assertByteCopy(t, copied, filepath.Join(upstream, filepath.Base(copied)))
		})
	}
}
