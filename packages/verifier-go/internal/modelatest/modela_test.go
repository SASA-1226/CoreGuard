package modelatest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", ".."))
}

func fixtureDir(t *testing.T) string {
	t.Helper()
	return filepath.Join(repoRoot(t), "examples", "vaultfire-model-a")
}

func verifierPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(fixtureDir(t), "verify.go")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func manifestPin(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	return sha256Hex(raw)
}

func copyFixture(t *testing.T) string {
	t.Helper()
	src := fixtureDir(t)
	dst := filepath.Join(t.TempDir(), "vaultfire-model-a")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read fixture dir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			t.Fatalf("write %s: %v", e.Name(), err)
		}
	}
	return dst
}

// retamperManifest recomputes the raw hash of one changed file and re-seals the
// manifest only for the test copy, so the verifier must reach the deeper check.
func retamperManifest(t *testing.T, dir, filename string) string {
	t.Helper()
	mp := filepath.Join(dir, "manifest.json")
	raw, err := os.ReadFile(mp)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse manifest: %v", err)
	}
	files, ok := doc["files"].(map[string]any)
	if !ok {
		t.Fatal("manifest.files missing")
	}
	b, err := os.ReadFile(filepath.Join(dir, filename))
	if err != nil {
		t.Fatalf("read %s: %v", filename, err)
	}
	files[filename] = sha256Hex(b)
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	out = append(out, '\n')
	if err := os.WriteFile(mp, out, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	return manifestPin(t, dir)
}

func runVerifier(t *testing.T, dir string, args ...string) (string, string, int) {
	t.Helper()
	argv := append([]string{"run", verifierPath(t), "--dir", dir}, args...)
	cmd := exec.Command("go", argv...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if ok := errorsAs(err, &ee); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("go run failed to start: %v", err)
		}
	}
	return stdout.String(), stderr.String(), code
}

func errorsAs(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func TestModelAGoMissingManifestPin(t *testing.T) {
	dir := copyFixture(t)
	stdout, stderr, code := runVerifier(t, dir)
	if code == 0 {
		t.Fatalf("expected failure without a pin; stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "MANIFEST_PIN_REQUIRED") {
		t.Fatalf("expected MANIFEST_PIN_REQUIRED, got stdout=%s stderr=%s", stdout, stderr)
	}
}

func TestModelAGoWrongManifestPin(t *testing.T) {
	dir := copyFixture(t)
	stdout, stderr, code := runVerifier(t, dir, "--expected-manifest-sha256", "sha256:"+strings.Repeat("0", 64))
	if code == 0 {
		t.Fatalf("expected failure with wrong pin; stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "MANIFEST_PIN_MISMATCH") {
		t.Fatalf("expected MANIFEST_PIN_MISMATCH, got stdout=%s stderr=%s", stdout, stderr)
	}
}

func TestModelAGoDuplicateJSONKeys(t *testing.T) {
	dir := copyFixture(t)
	bp := filepath.Join(dir, "bundle.json")
	raw, err := os.ReadFile(bp)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	needle := "\"schema\": \"coreguard.vf-model-a.bundle/5\","
	if !strings.Contains(string(raw), needle) {
		t.Fatal("bundle schema needle not found")
	}
	mutated := strings.Replace(string(raw), needle, needle+"\n  "+needle, 1)
	if err := os.WriteFile(bp, []byte(mutated), 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	pin := retamperManifest(t, dir, "bundle.json")
	stdout, stderr, code := runVerifier(t, dir, "--expected-manifest-sha256", pin)
	if code == 0 {
		t.Fatalf("expected failure on duplicate keys; stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "DUPLICATE_KEY") {
		t.Fatalf("expected DUPLICATE_KEY, got stdout=%s stderr=%s", stdout, stderr)
	}
}

func TestModelAGoUnsafeInteger(t *testing.T) {
	dir := copyFixture(t)
	bp := filepath.Join(dir, "bundle.json")
	raw, err := os.ReadFile(bp)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	needle := "\"amount_minor\": 250000"
	if !strings.Contains(string(raw), needle) {
		t.Fatal("bundle amount needle not found")
	}
	mutated := strings.Replace(string(raw), needle, "\"amount_minor\": 9007199254740993", 1)
	if err := os.WriteFile(bp, []byte(mutated), 0o644); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	pin := retamperManifest(t, dir, "bundle.json")
	stdout, stderr, code := runVerifier(t, dir, "--expected-manifest-sha256", pin)
	if code == 0 {
		t.Fatalf("expected failure on unsafe integer; stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "UNSAFE_INTEGER") {
		t.Fatalf("expected UNSAFE_INTEGER, got stdout=%s stderr=%s", stdout, stderr)
	}
}

func TestModelAGoTamperedReceiverExpectations(t *testing.T) {
	dir := copyFixture(t)
	rp := filepath.Join(dir, "receiver-expectations.json")
	raw, err := os.ReadFile(rp)
	if err != nil {
		t.Fatalf("read receiver expectations: %v", err)
	}
	needle := "\"amount_minor\": 250000"
	if !strings.Contains(string(raw), needle) {
		t.Fatal("receiver amount needle not found")
	}
	mutated := strings.Replace(string(raw), needle, "\"amount_minor\": 999999", 1)
	if err := os.WriteFile(rp, []byte(mutated), 0o644); err != nil {
		t.Fatalf("write receiver expectations: %v", err)
	}
	pin := retamperManifest(t, dir, "receiver-expectations.json")
	stdout, stderr, code := runVerifier(t, dir, "--expected-manifest-sha256", pin)
	if code == 0 {
		t.Fatalf("expected failure on tampered receiver expectations; stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "FAIL A01 -> computed=HOLD/AMOUNT_MISMATCH") {
		t.Fatalf("expected A01 HOLD/AMOUNT_MISMATCH, got stdout=%s stderr=%s", stdout, stderr)
	}
}

func TestModelAGoLocalReplayStoreConsumption(t *testing.T) {
	dir := copyFixture(t)
	pin := manifestPin(t, dir)
	store := filepath.Join(t.TempDir(), "replay-store.json")

	stdout, stderr, code := runVerifier(t, dir, "--expected-manifest-sha256", pin, "--replay-store", store)
	if code != 0 {
		t.Fatalf("first run should pass; code=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "VAULTFIRE-MODEL-A: OK (34 cases") {
		t.Fatalf("expected 34-case OK on first run, got stdout=%s stderr=%s", stdout, stderr)
	}
	raw, err := os.ReadFile(store)
	if err != nil {
		t.Fatalf("replay store not written: %v", err)
	}
	if !strings.Contains(string(raw), "coreguard.vf-model-a.replay-store/1") {
		t.Fatalf("unexpected replay store schema: %s", raw)
	}

	stdout, stderr, code = runVerifier(t, dir, "--expected-manifest-sha256", pin, "--replay-store", store)
	if code == 0 {
		t.Fatalf("second run should fail on consumed replay; stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "FAIL A01 -> computed=HOLD/REPLAY_CONSUMED") {
		t.Fatalf("expected A01 REPLAY_CONSUMED, got stdout=%s stderr=%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "FAIL A07b -> computed=HOLD/REPLAY_CONSUMED") {
		t.Fatalf("expected A07b REPLAY_CONSUMED, got stdout=%s stderr=%s", stdout, stderr)
	}
}
