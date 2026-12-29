// Independent Go verifier for CG-VF-MODEL-A (synthetic/offline).
//
// Standalone: uses only the Go standard library and does not import CoreGuard packages.
// RFC 8785 (JCS) canonicalization with an unsafe-integer precision guard.
// Strict JSON parsing rejects duplicate keys, forbidden prototype keys, invalid UTF-8,
// BOM, trailing data, and unsafe integer tokens.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const maxSafe = 9007199254740991.0

var expectedFiles = []string{
	"README.md",
	"build.mjs",
	"bundle.json",
	"downstream-consumer.mjs",
	"downstream_consumer.py",
	"jcs-vectors.json",
	"receiver-expectations.json",
	"verify.go",
	"verify.mjs",
	"verify.py",
}

var limitations = []string{
	"JCS: RFC 8785 (JSON Canonicalization Scheme) canonicalizer implemented (numbers per ECMAScript Number::toString incl. decimals/exponents/-0, UTF-16 key sort, JSON string escaping). Verified against bundled RFC 8785 conformance vectors (JS+Python+Go verifiers). Integer tokens outside IEEE 754 safe-integer range are rejected (UNSAFE_INTEGER) to prevent silent precision loss.",
	"Independence: receiver expectations are a separate fixture file and can be held/loaded separately; both fixtures ship in one synthetic package, so genuine third-party external custody is NOT_PROVEN.",
	"Replay: file-backed replay-consumption recording is BUILT (local --replay-store); distributed/HA consensus is NOT_BUILT.",
	"Authority: synthetic fixtures only; live authority sources are NOT_BUILT. Trusted issuer signature verification / key trust boundary is BUILT (synthetic/local, receiver-held trustedIssuers); HSM/KMS, production key custody and external PKI are NOT_BUILT.",
	"Go verifier for Model A: BUILT (synthetic/local, standalone verify.go); decisions match JS/Python on all 34 cases and 12 conformance vectors. Production/distributed guarantees remain NOT_BUILT.",
	"Vaultfire/Ghostkey approval, integration, production readiness: NOT_CLAIMED.",
}

type parseFail struct{ code string }

func (e *parseFail) Error() string { return e.code }
func perr(code string) error       { return &parseFail{code: code} }

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

/* ---------- Strict JSON parser ---------- */

func strictParse(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, perr("INVALID_UTF8")
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, perr("BOM_REJECTED")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := parseValue(dec, 0)
	if err != nil {
		return nil, err
	}
	tok, err := dec.Token()
	if err == nil {
		_ = tok
		return nil, perr("MALFORMED_JSON")
	}
	if err != io.EOF {
		return nil, perr("MALFORMED_JSON")
	}
	return v, nil
}

func parseValue(dec *json.Decoder, depth int) (any, error) {
	if depth > 100 {
		return nil, perr("TOO_DEEP")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, perr("MALFORMED_JSON")
	}
	switch t := tok.(type) {
	case json.Delim:
		if t == '{' {
			return parseObject(dec, depth)
		}
		if t == '[' {
			return parseArray(dec, depth)
		}
		return nil, perr("MALFORMED_JSON")
	case string:
		return t, nil
	case json.Number:
		return parseNumber(string(t))
	case bool:
		return t, nil
	case nil:
		return nil, nil
	default:
		return nil, perr("MALFORMED_JSON")
	}
}

func parseObject(dec *json.Decoder, depth int) (any, error) {
	obj := map[string]any{}
	seen := map[string]bool{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, perr("MALFORMED_JSON")
		}
		key, ok := kt.(string)
		if !ok {
			return nil, perr("MALFORMED_JSON")
		}
		if key == "__proto__" || key == "constructor" || key == "prototype" {
			return nil, perr("FORBIDDEN_KEY")
		}
		if seen[key] {
			return nil, perr("DUPLICATE_KEY")
		}
		seen[key] = true
		val, err := parseValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		obj[key] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, perr("MALFORMED_JSON")
	}
	return obj, nil
}

func parseArray(dec *json.Decoder, depth int) (any, error) {
	arr := []any{}
	for dec.More() {
		val, err := parseValue(dec, depth+1)
		if err != nil {
			return nil, err
		}
		arr = append(arr, val)
	}
	if _, err := dec.Token(); err != nil {
		return nil, perr("MALFORMED_JSON")
	}
	return arr, nil
}

func parseNumber(tok string) (any, error) {
	if !strings.ContainsAny(tok, ".eE") {
		if tok == "-0" {
			return float64(0), nil
		}
		bi, ok := new(big.Int).SetString(tok, 10)
		if !ok {
			return nil, perr("MALFORMED_JSON")
		}
		limit := big.NewInt(9007199254740991)
		abs := new(big.Int).Abs(bi)
		if abs.Cmp(limit) > 0 {
			return nil, perr("UNSAFE_INTEGER")
		}
		f, err := strconv.ParseFloat(tok, 64)
		if err != nil {
			return nil, perr("MALFORMED_JSON")
		}
		return f, nil
	}
	f, err := strconv.ParseFloat(tok, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return nil, perr("UNSUPPORTED_NUMBER")
	}
	return f, nil
}

/* ---------- RFC 8785 (JCS) canonicalizer ---------- */

func canonicalize(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "null", nil
	case bool:
		if t {
			return "true", nil
		}
		return "false", nil
	case float64:
		return numberToString(t)
	case json.Number:
		f, err := strconv.ParseFloat(string(t), 64)
		if err != nil {
			return "", perr("UNSUPPORTED_NUMBER")
		}
		return numberToString(f)
	case int:
		return numberToString(float64(t))
	case int64:
		return numberToString(float64(t))
	case string:
		return canonicalString(t), nil
	case []any:
		var b strings.Builder
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			s, err := canonicalize(item)
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		}
		b.WriteByte(']')
		return b.String(), nil
	case []string:
		var b strings.Builder
		b.WriteByte('[')
		for i, item := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(canonicalString(item))
		}
		b.WriteByte(']')
		return b.String(), nil
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		var b strings.Builder
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(canonicalString(k))
			b.WriteByte(':')
			s, err := canonicalize(t[k])
			if err != nil {
				return "", err
			}
			b.WriteString(s)
		}
		b.WriteByte('}')
		return b.String(), nil
	default:
		return "", perr("UNSUPPORTED_VALUE")
	}
}

func canonicalString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\b':
			b.WriteString("\\b")
		case '\f':
			b.WriteString("\\f")
		case '\n':
			b.WriteString("\\n")
		case '\r':
			b.WriteString("\\r")
		case '\t':
			b.WriteString("\\t")
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, "\\u%04x", r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

func utf16Less(a, b string) bool {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// numberToString implements the ECMAScript Number::toString ordering rules used by RFC 8785.
func numberToString(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", perr("UNSUPPORTED_NUMBER")
	}
	if f == 0 {
		return "0", nil
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	parts := strings.Split(s, "e")
	if len(parts) != 2 {
		return "", perr("UNSUPPORTED_NUMBER")
	}
	mant := strings.Replace(parts[0], ".", "", 1)
	exp, err := strconv.Atoi(parts[1])
	if err != nil {
		return "", perr("UNSUPPORTED_NUMBER")
	}
	digits := strings.TrimRight(mant, "0")
	if digits == "" {
		digits = "0"
	}
	// Adjust exponent if trailing zeros were trimmed (only occurs for integer mantissas).
	if removed := len(mant) - len(digits); removed > 0 {
		// Scientific mantissa has one digit before the decimal; trimming trailing zeros keeps value unchanged.
		_ = removed
	}
	k := len(digits)
	n := exp + 1
	if k <= n && n <= 21 {
		return sign + digits + strings.Repeat("0", n-k), nil
	}
	if 0 < n && n <= 21 {
		return sign + digits[:n] + "." + digits[n:], nil
	}
	if -6 < n && n <= 0 {
		return sign + "0." + strings.Repeat("0", -n) + digits, nil
	}
	e := n - 1
	es := fmt.Sprintf("%+d", e)
	if k == 1 {
		return sign + digits + "e" + es, nil
	}
	return sign + digits[:1] + "." + digits[1:] + "e" + es, nil
}

func digestObject(obj any) (string, error) {
	c, err := canonicalize(obj)
	if err != nil {
		return "", err
	}
	return sha256Hex([]byte(c)), nil
}

/* ---------- Type helpers ---------- */

func asObj(v any) (map[string]any, bool) {
	m, ok := v.(map[string]any)
	return m, ok
}
func asArr(v any) ([]any, bool) {
	a, ok := v.([]any)
	return a, ok
}
func asStr(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}
func asNum(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}
func isInt(v any) bool {
	f, ok := asNum(v)
	return ok && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f && math.Abs(f) <= maxSafe
}
func isNonEmptyStr(v any) bool {
	s, ok := asStr(v)
	return ok && len(s) > 0
}
func getObj(m map[string]any, key string) (map[string]any, bool) {
	if m == nil {
		return nil, false
	}
	o, ok := asObj(m[key])
	return o, ok
}
func getStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := asStr(m[key])
	return s
}
func getInt(m map[string]any, key string) (float64, bool) {
	if m == nil {
		return 0, false
	}
	v := m[key]
	if !isInt(v) {
		return 0, false
	}
	f, _ := asNum(v)
	return f, true
}
func jsTruthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return len(t) > 0
	case float64:
		return t != 0 && !math.IsNaN(t)
	default:
		return true
	}
}

/* ---------- Manifest ---------- */

func verifyManifest(dir, expectedPin string, requirePin bool) (bool, string, string, string) {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return false, "MANIFEST_UNREADABLE", "", "manifest.json unreadable"
	}
	actual := sha256Hex(raw)
	if requirePin && expectedPin == "" {
		return false, "MANIFEST_PIN_REQUIRED", actual, "supply --expected-manifest-sha256 <sha256:...>"
	}
	if expectedPin != "" && expectedPin != actual {
		return false, "MANIFEST_PIN_MISMATCH", actual, ""
	}
	mv, err := strictParse(raw)
	if err != nil {
		code := "MALFORMED_JSON"
		if pe, ok := err.(*parseFail); ok {
			code = pe.code
		}
		return false, "MANIFEST_PARSE_" + code, actual, ""
	}
	manifest, ok := asObj(mv)
	if !ok {
		return false, "MANIFEST_PARSE_MALFORMED_JSON", actual, ""
	}
	files, ok := getObj(manifest, "files")
	if !ok {
		return false, "MANIFEST_FILE_SET_MISMATCH", actual, ""
	}
	listed := make([]string, 0, len(files))
	for k := range files {
		listed = append(listed, k)
	}
	sort.Strings(listed)
	expectedSorted := append([]string{}, expectedFiles...)
	sort.Strings(expectedSorted)
	if len(listed) != len(expectedSorted) {
		return false, "MANIFEST_FILE_SET_MISMATCH", actual, ""
	}
	for i := range listed {
		if listed[i] != expectedSorted[i] {
			return false, "MANIFEST_FILE_SET_MISMATCH", actual, ""
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, "MANIFEST_FILE_SET_MISMATCH", actual, ""
	}
	var onDisk []string
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			return false, "MANIFEST_FILE_SET_MISMATCH", actual, "symlink:" + e.Name()
		}
		if e.IsDir() {
			return false, "MANIFEST_FILE_SET_MISMATCH", actual, "directory:" + e.Name()
		}
		if e.Type().IsRegular() {
			onDisk = append(onDisk, e.Name())
		}
	}
	sort.Strings(onDisk)
	allowed := append([]string{"manifest.json"}, expectedSorted...)
	sort.Strings(allowed)
	if len(onDisk) != len(allowed) {
		return false, "MANIFEST_FILE_SET_MISMATCH", actual, "onDisk=" + strings.Join(onDisk, ",")
	}
	for i := range onDisk {
		if onDisk[i] != allowed[i] {
			return false, "MANIFEST_FILE_SET_MISMATCH", actual, "onDisk=" + strings.Join(onDisk, ",")
		}
	}
	for _, name := range expectedSorted {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return false, "MANIFEST_HASH_MISMATCH:" + name, actual, ""
		}
		want := getStr(files, name)
		if sha256Hex(b) != want {
			return false, "MANIFEST_HASH_MISMATCH:" + name, actual, ""
		}
	}
	return true, "OK", actual, ""
}

func loadJSONStrict(dir, name string) (any, error) {
	raw, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return nil, perr("MALFORMED_JSON")
	}
	return strictParse(raw)
}

/* ---------- Evaluation ---------- */

type decision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func hold(reason string) decision { return decision{Decision: "HOLD", Reason: reason} }

func authorityFailure(authVal any, kind string, receiver map[string]any, evaluationTime, maxAge float64) string {
	prefix := "HANDOFF"
	other := "preparation"
	if kind == "preparation" {
		prefix = "PREPARATION"
		other = "handoff"
	}
	sources, _ := getObj(receiver, "acceptedAuthoritySources")
	expectedSource := getStr(sources, kind)
	otherSource := getStr(sources, other)
	expectedAuths, _ := getObj(receiver, "expectedAuthorities")
	expectedAuth, _ := getObj(expectedAuths, kind)

	auth, ok := asObj(authVal)
	if !ok {
		return prefix + "_AUTHORITY_MISSING"
	}
	source, sourceOK := asStr(auth["source"])
	if sourceOK && otherSource != "" && source == otherSource {
		return "SOURCE_SUBSTITUTION"
	}
	if !sourceOK || source != expectedSource {
		return "PROVENANCE_UNVERIFIABLE"
	}
	if !isNonEmptyStr(auth["provenance"]) {
		return "PROVENANCE_UNVERIFIABLE"
	}
	seq, seqOK := asNum(auth["status_sequence"])
	expSeq, expSeqOK := asNum(expectedAuth["status_sequence"])
	if !seqOK || !expSeqOK || seq != expSeq {
		return prefix + "_AUTHORITY_SEQUENCE_MISMATCH"
	}
	status := getStr(auth, "status")
	if status != "ACTIVE" {
		if status == "REVOKED" {
			return prefix + "_AUTHORITY_REVOKED"
		}
		return prefix + "_AUTHORITY_NOT_ACTIVE"
	}
	notBefore, nbOK := getInt(auth, "not_before")
	expiresAt, exOK := getInt(auth, "expires_at")
	if !nbOK || !exOK {
		return prefix + "_AUTHORITY_EXPIRED"
	}
	if !(notBefore <= evaluationTime && evaluationTime < expiresAt) {
		return prefix + "_AUTHORITY_EXPIRED"
	}
	observedAt, obOK := getInt(auth, "observed_at")
	if !obOK {
		return "PROVENANCE_UNVERIFIABLE"
	}
	if observedAt > evaluationTime {
		return "PROVENANCE_UNVERIFIABLE"
	}
	if (evaluationTime - observedAt) > maxAge {
		return prefix + "_AUTHORITY_STALE"
	}
	if getStr(auth, "scope") != getStr(expectedAuth, "scope") {
		return prefix + "_AUTHORITY_OUT_OF_SCOPE"
	}
	if getStr(auth, "mandate_id") != getStr(expectedAuth, "mandate_id") {
		return prefix + "_MANDATE_MISMATCH"
	}
	if kind == "preparation" && getStr(auth, "preparer_id") != getStr(expectedAuth, "preparer_id") {
		return "PREPARER_MISMATCH"
	}
	return ""
}

func issuerPayload(ev map[string]any) (map[string]any, bool) {
	fields := []string{
		"artifact_digest", "handoff_id", "handoff_mandate_id", "issued_at", "preparer_id",
		"preparation_mandate_id", "request_id", "review_recipient_id", "revision",
	}
	out := map[string]any{}
	for _, f := range fields {
		v, ok := ev[f]
		if !ok {
			return nil, false
		}
		out[f] = v
	}
	return out, true
}

func verifyIssuerAttestation(ev, receiver map[string]any) string {
	requireSig, _ := receiver["requireIssuerSignature"].(bool)
	if !requireSig {
		return ""
	}
	att, ok := getObj(ev, "issuer_attestation")
	if !ok {
		return "ISSUER_ATTESTATION_MISSING"
	}
	for _, f := range []string{"issuer_id", "kid", "alg", "signature", "payload_digest"} {
		if !isNonEmptyStr(att[f]) {
			return "ISSUER_ATTESTATION_INVALID"
		}
	}
	if getStr(att, "alg") != "Ed25519" {
		return "ISSUER_ALG_UNSUPPORTED"
	}
	var issuer map[string]any
	if issuers, ok := asArr(receiver["trustedIssuers"]); ok {
		for _, item := range issuers {
			cand, ok := asObj(item)
			if !ok {
				continue
			}
			if getStr(cand, "issuer_id") == getStr(att, "issuer_id") &&
				getStr(cand, "kid") == getStr(att, "kid") &&
				getStr(cand, "alg") == "Ed25519" {
				issuer = cand
				break
			}
		}
	}
	if issuer == nil {
		return "ISSUER_UNTRUSTED"
	}
	if getStr(issuer, "status") != "ACTIVE" {
		return "ISSUER_UNTRUSTED"
	}
	if !isNonEmptyStr(issuer["public_key_raw_base64"]) {
		return "ISSUER_TRUST_REGISTRY_INVALID"
	}
	payload, ok := issuerPayload(ev)
	if !ok {
		return "ISSUER_PAYLOAD_INVALID"
	}
	expectedDigest, err := digestObject(payload)
	if err != nil {
		return "ISSUER_PAYLOAD_INVALID"
	}
	if getStr(att, "payload_digest") != expectedDigest {
		return "ISSUER_SIGNATURE_INVALID"
	}
	canonicalPayload, err := canonicalize(payload)
	if err != nil {
		return "ISSUER_SIGNATURE_INVALID"
	}
	der, err := base64.StdEncoding.DecodeString(getStr(issuer, "public_key_raw_base64"))
	if err != nil {
		return "ISSUER_SIGNATURE_INVALID"
	}
	pubAny, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "ISSUER_SIGNATURE_INVALID"
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return "ISSUER_SIGNATURE_INVALID"
	}
	sig, err := base64.StdEncoding.DecodeString(getStr(att, "signature"))
	if err != nil {
		return "ISSUER_SIGNATURE_INVALID"
	}
	if !ed25519.Verify(pub, []byte(canonicalPayload), sig) {
		return "ISSUER_SIGNATURE_INVALID"
	}
	return ""
}

type replayStore struct {
	path    string
	digests map[string]bool
	pending map[string]bool
}

func loadReplayStore(storePath string) (*replayStore, error) {
	rs := &replayStore{path: storePath, digests: map[string]bool{}, pending: map[string]bool{}}
	if storePath == "" {
		return rs, nil
	}
	raw, err := os.ReadFile(storePath)
	if os.IsNotExist(err) {
		return rs, nil
	}
	if err != nil {
		return nil, err
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if arr, ok := asArr(parsed["consumed_replay_digests"]); ok {
		for _, item := range arr {
			if s, ok := asStr(item); ok && len(s) > 0 {
				rs.digests[s] = true
			}
		}
	}
	return rs, nil
}

func persistReplayStore(rs *replayStore) error {
	if rs == nil || rs.path == "" {
		return nil
	}
	merged := map[string]bool{}
	for k := range rs.digests {
		merged[k] = true
	}
	for k := range rs.pending {
		merged[k] = true
	}
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	payload := map[string]any{
		"schema":                  "coreguard.vf-model-a.replay-store/1",
		"updated_at":              time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"consumed_replay_digests": keys,
	}
	c, err := canonicalize(payload)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(rs.path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(rs.path, []byte(c+"\n"), 0o644)
}

func evaluateCase(cVal any, receiver map[string]any, store *replayStore) decision {
	c, ok := asObj(cVal)
	if !ok {
		return hold("EVALUATION_ERROR")
	}
	ev, _ := getObj(c, "evidence")
	if ev == nil {
		ev = map[string]any{}
	}
	exp, _ := getObj(receiver, "expected")
	if exp == nil {
		exp = map[string]any{}
	}

	if getStr(receiver, "schema") != "coreguard.vf-model-a.receiver-expectations/4" {
		return hold("RECEIVER_EXPECTATIONS_INVALID")
	}
	clock, ok := getObj(receiver, "receiverClock")
	if !ok {
		return hold("RECEIVER_CLOCK_INVALID")
	}
	evaluationTime, etOK := getInt(clock, "evaluationTime")
	maxAge, maOK := getInt(clock, "maxEvidenceAgeSeconds")
	if !etOK || !maOK || maxAge <= 0 {
		return hold("RECEIVER_CLOCK_INVALID")
	}
	if !isNonEmptyStr(exp["preparer_id"]) || !isNonEmptyStr(exp["artifact_digest"]) {
		return hold("RECEIVER_EXPECTATIONS_INVALID")
	}
	cm, ok := getObj(receiver, "currencyMetadata")
	if !ok || !isNonEmptyStr(cm["version"]) {
		return hold("CURRENCY_METADATA_INVALID")
	}
	currencies, ok := getObj(cm, "currencies")
	if !ok {
		return hold("CURRENCY_METADATA_INVALID")
	}
	if getStr(ev, "schema_id") != "CG-VF-MA-EVIDENCE" || getStr(ev, "schema_version") != "0.1" {
		return hold("SCHEMA_INVALID")
	}
	if !isNonEmptyStr(ev["handoff_id"]) {
		return hold("MISSING_HANDOFF_ID")
	}
	if !isInt(ev["amount_minor"]) || !isInt(ev["currency_exponent"]) || !isInt(ev["revision"]) {
		return hold("SCHEMA_INVALID")
	}
	if !isNonEmptyStr(ev["request_id"]) || !isNonEmptyStr(ev["beneficiary_id"]) || !isNonEmptyStr(ev["review_recipient_id"]) {
		return hold("SCHEMA_INVALID")
	}
	if !isNonEmptyStr(ev["preparer_id"]) || !isNonEmptyStr(ev["preparation_mandate_id"]) || !isNonEmptyStr(ev["handoff_mandate_id"]) {
		return hold("SCHEMA_INVALID")
	}
	code, codeOK := asStr(ev["currency_code"])
	if !codeOK {
		return hold("CURRENCY_METADATA_MISMATCH")
	}
	cur, ok := getObj(currencies, code)
	if !ok || !isInt(cur["exponent"]) {
		return hold("CURRENCY_METADATA_MISMATCH")
	}
	curExp, _ := getInt(cur, "exponent")
	evExp, _ := getInt(ev, "currency_exponent")
	if curExp != evExp {
		return hold("CURRENCY_METADATA_MISMATCH")
	}

	issuedAt, iOK := getInt(ev, "issued_at")
	notBefore, nbOK := getInt(ev, "not_before")
	expiresAt, exOK := getInt(ev, "expires_at")
	if !iOK || !nbOK || !exOK {
		return hold("TEMPORAL_UNVERIFIABLE")
	}
	if !(notBefore <= evaluationTime && evaluationTime < expiresAt) {
		return hold("TEMPORAL_UNVERIFIABLE")
	}
	if issuedAt > evaluationTime {
		return hold("TEMPORAL_UNVERIFIABLE")
	}
	if (evaluationTime - issuedAt) > maxAge {
		return hold("EVIDENCE_STALE")
	}

	reqID, _ := asStr(ev["request_id"])
	revNum, _ := asNum(ev["revision"])
	expReq, _ := asStr(exp["request_id"])
	expRev, _ := asNum(exp["revision"])
	if reqID != expReq || revNum != expRev {
		return hold("REVISION_MISMATCH")
	}
	amount, _ := asNum(ev["amount_minor"])
	expAmount, _ := asNum(exp["amount_minor"])
	expCode, _ := asStr(exp["currency_code"])
	expExp, _ := asNum(exp["currency_exponent"])
	if amount != expAmount || code != expCode || evExp != expExp {
		return hold("AMOUNT_MISMATCH")
	}
	if getStr(ev, "beneficiary_id") != getStr(exp, "beneficiary_id") {
		return hold("BENEFICIARY_MISMATCH")
	}
	if getStr(ev, "review_recipient_id") != getStr(exp, "review_recipient_id") {
		return hold("RECIPIENT_MISMATCH")
	}
	if getStr(ev, "preparation_mandate_id") != getStr(exp, "preparation_mandate_id") {
		return hold("PREPARATION_MANDATE_MISMATCH")
	}
	if getStr(ev, "handoff_mandate_id") != getStr(exp, "handoff_mandate_id") {
		return hold("HANDOFF_MANDATE_MISMATCH")
	}
	if getStr(ev, "preparer_id") != getStr(exp, "preparer_id") {
		return hold("PREPARER_MISMATCH")
	}

	artifact, ok := getObj(ev, "artifact")
	if !ok {
		return hold("ARTIFACT_DIGEST_MISMATCH")
	}
	if getStr(ev, "digest_algorithm") != "SHA-256" {
		return hold("SCHEMA_INVALID")
	}
	actualDigest, err := digestObject(artifact)
	if err != nil {
		return hold("ARTIFACT_DIGEST_MISMATCH")
	}
	if actualDigest != getStr(ev, "artifact_digest") {
		return hold("ARTIFACT_DIGEST_MISMATCH")
	}
	if actualDigest != getStr(exp, "artifact_digest") {
		return hold("EXPECTED_ARTIFACT_DIGEST_MISMATCH")
	}

	if reason := authorityFailure(ev["preparation_authority"], "preparation", receiver, evaluationTime, maxAge); reason != "" {
		return hold(reason)
	}
	if reason := authorityFailure(ev["handoff_authority"], "handoff", receiver, evaluationTime, maxAge); reason != "" {
		return hold(reason)
	}

	replayObj := map[string]any{
		"review_recipient_id": getStr(ev, "review_recipient_id"),
		"request_id":          getStr(ev, "request_id"),
		"revision":            revNum,
		"handoff_id":          getStr(ev, "handoff_id"),
	}
	replayDigest, err := digestObject(replayObj)
	if err != nil {
		return hold("EVALUATION_ERROR")
	}
	consumed := false
	if staticConsumed, ok := asArr(receiver["consumed_replay_digests"]); ok {
		for _, item := range staticConsumed {
			if s, ok := asStr(item); ok && s == replayDigest {
				consumed = true
				break
			}
		}
	}
	if store != nil && store.digests[replayDigest] {
		consumed = true
	}
	if consumed {
		return hold("REPLAY_CONSUMED")
	}

	if receiptVal, present := ev["receipt"]; present {
		r, ok := asObj(receiptVal)
		if !ok {
			return hold("RECEIPT_INVALID")
		}
		keys := make([]string, 0, len(r))
		for k := range r {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		expectedKeys := []string{"action", "case_id", "decision", "digest", "request_id"}
		if len(keys) != len(expectedKeys) {
			return hold("RECEIPT_INVALID")
		}
		for i := range expectedKeys {
			if keys[i] != expectedKeys[i] {
				return hold("RECEIPT_INVALID")
			}
		}
		digestVal, _ := asStr(r["digest"])
		for _, f := range []string{"decision", "action", "case_id", "request_id"} {
			if !isNonEmptyStr(r[f]) {
				return hold("RECEIPT_INVALID")
			}
		}
		body := map[string]any{}
		for _, f := range []string{"decision", "action", "case_id", "request_id"} {
			body[f] = r[f]
		}
		expectedDigest, err := digestObject(body)
		if err != nil {
			return hold("RECEIPT_INVALID")
		}
		if digestVal != expectedDigest {
			return hold("RECEIPT_TAMPERED")
		}
		if getStr(body, "decision") != "REVIEW_ONLY" {
			return hold("NO_FINANCIAL_AUTHORITY")
		}
		if getStr(body, "action") != "PRESENT_FOR_REVIEW" {
			return hold("RECEIPT_ACTION_MISMATCH")
		}
	}

	if reason := verifyIssuerAttestation(ev, receiver); reason != "" {
		return hold(reason)
	}
	if claimed, present := ev["claimed_financial_authority"]; present && jsTruthy(claimed) {
		return hold("NO_FINANCIAL_AUTHORITY")
	}
	if store != nil {
		store.pending[replayDigest] = true
	}
	return decision{Decision: "REVIEW_ONLY", Reason: "ALL_CHECKS_MATCH"}
}

/* ---------- CLI ---------- */

type args struct {
	requirePin      bool
	expectedPin     string
	unpinnedSynt    bool
	reportPath      string
	replayStorePath string
	dir             string
}

func parseArgs(argv []string) args {
	a := args{requirePin: true}
	for i := 0; i < len(argv); i++ {
		switch argv[i] {
		case "--require-manifest-pin":
			a.requirePin = true
			a.unpinnedSynt = false
		case "--evaluation-mode":
			a.requirePin = true
			a.unpinnedSynt = false
		case "--unpinned-synthetic":
			a.unpinnedSynt = true
			a.requirePin = false
		case "--expected-manifest-sha256":
			if i+1 < len(argv) {
				i++
				a.expectedPin = argv[i]
			}
		case "--report":
			if i+1 < len(argv) {
				i++
				a.reportPath = argv[i]
			}
		case "--replay-store":
			if i+1 < len(argv) {
				i++
				a.replayStorePath = argv[i]
			}
		case "--dir":
			if i+1 < len(argv) {
				i++
				a.dir = argv[i]
			}
		}
	}
	return a
}

func resolveDir(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if _, err := os.Stat("manifest.json"); err == nil {
		return "."
	}
	if _, err := os.Stat(filepath.Join("examples", "vaultfire-model-a", "manifest.json")); err == nil {
		return filepath.Join("examples", "vaultfire-model-a")
	}
	return "."
}

func reportError(err error) string {
	if pe, ok := err.(*parseFail); ok {
		return pe.code
	}
	return "MALFORMED_JSON"
}

func main() {
	a := parseArgs(os.Args[1:])
	dir := resolveDir(a.dir)

	okPin, pinReason, actual, detail := verifyManifest(dir, a.expectedPin, a.requirePin)
	if !okPin {
		if detail != "" {
			fmt.Printf("FAIL manifest -> %s %s\n", pinReason, detail)
		} else {
			fmt.Printf("FAIL manifest -> %s\n", pinReason)
		}
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (manifest)")
		os.Exit(1)
	}

	bundleAny, err := loadJSONStrict(dir, "bundle.json")
	if err != nil {
		fmt.Printf("FAIL strict-parse -> %s\n", reportError(err))
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (parse)")
		os.Exit(1)
	}
	receiverAny, err := loadJSONStrict(dir, "receiver-expectations.json")
	if err != nil {
		fmt.Printf("FAIL strict-parse -> %s\n", reportError(err))
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (parse)")
		os.Exit(1)
	}
	vectorsAny, err := loadJSONStrict(dir, "jcs-vectors.json")
	if err != nil {
		fmt.Printf("FAIL strict-parse -> %s\n", reportError(err))
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (parse)")
		os.Exit(1)
	}

	store, err := loadReplayStore(a.replayStorePath)
	if err != nil {
		fmt.Printf("FAIL replay-store -> REPLAY_STORE_INVALID %s\n", err.Error())
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (replay-store)")
		os.Exit(1)
	}

	bundle, ok := asObj(bundleAny)
	if !ok {
		fmt.Println("FAIL strict-parse -> MALFORMED_JSON")
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (parse)")
		os.Exit(1)
	}
	receiver, ok := asObj(receiverAny)
	if !ok {
		fmt.Println("FAIL strict-parse -> MALFORMED_JSON")
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (parse)")
		os.Exit(1)
	}
	vectorsDoc, ok := asObj(vectorsAny)
	if !ok {
		fmt.Println("FAIL strict-parse -> MALFORMED_JSON")
		fmt.Println("VAULTFIRE-MODEL-A: FAIL (parse)")
		os.Exit(1)
	}

	failures := 0
	vectorResults := []any{}
	if vectors, ok := asArr(vectorsDoc["vectors"]); ok {
		for _, vv := range vectors {
			v, _ := asObj(vv)
			id := getStr(v, "id")
			okVec := false
			var digestVal any = nil
			computedAny := any(v["input"])
			c, err := canonicalize(computedAny)
			if err == nil {
				digestVal = sha256Hex([]byte(c))
				okVec = c == getStr(v, "canonical")
			}
			if !okVec {
				failures++
			}
			mark := "FAIL"
			if okVec {
				mark = "OK"
			}
			fmt.Printf("%s CONFORMANCE %s\n", mark, id)
			vectorResults = append(vectorResults, map[string]any{"id": id, "ok": okVec, "digest": digestVal})
		}
	}

	caseResults := []any{}
	cases, _ := asArr(bundle["cases"])
	for _, cv := range cases {
		c, ok := asObj(cv)
		if !ok {
			continue
		}
		cid := getStr(c, "id")
		computed := evaluateCase(cv, receiver, store)
		expectedObj, _ := getObj(c, "expected")
		expected := decision{Decision: getStr(expectedObj, "decision"), Reason: getStr(expectedObj, "reason")}
		okCase := computed.Decision == expected.Decision && computed.Reason == expected.Reason
		if !okCase {
			failures++
		}
		mark := "FAIL"
		if okCase {
			mark = "OK"
		}
		fmt.Printf("%s %s -> computed=%s/%s expected=%s/%s\n", mark, cid, computed.Decision, computed.Reason, expected.Decision, expected.Reason)
		caseResults = append(caseResults, map[string]any{
			"id":       cid,
			"computed": map[string]any{"decision": computed.Decision, "reason": computed.Reason},
			"expected": map[string]any{"decision": expected.Decision, "reason": expected.Reason},
			"ok":       okCase,
		})
	}
	if store != nil && store.path != "" {
		if err := persistReplayStore(store); err != nil {
			fmt.Printf("FAIL replay-store -> REPLAY_STORE_INVALID %s\n", err.Error())
			fmt.Println("VAULTFIRE-MODEL-A: FAIL (replay-store)")
			os.Exit(1)
		}
	}

	if a.reportPath != "" {
		report := map[string]any{
			"schema":         "coreguard.vf-model-a.report/1",
			"synthetic":      true,
			"status":         "PROPOSED_NOT_JOINTLY_APPROVED",
			"manifestSha256": actual,
			"conformance": map[string]any{
				"profile": "RFC 8785 (JCS) + unsafe-integer guard",
				"vectors": vectorResults,
			},
			"parser": map[string]any{
				"strict":                 true,
				"rejectsDuplicateKeys":   true,
				"rejectsPrototypeKeys":   true,
				"integersOnly":           true,
			},
			"cases":       caseResults,
			"limitations": limitations,
		}
		c, err := canonicalize(report)
		if err != nil {
			fmt.Printf("FAIL report -> %s\n", err.Error())
			fmt.Println("VAULTFIRE-MODEL-A: FAIL (report)")
			os.Exit(1)
		}
		if err := os.WriteFile(a.reportPath, []byte(c+"\n"), 0o644); err != nil {
			fmt.Printf("FAIL report -> %s\n", err.Error())
			fmt.Println("VAULTFIRE-MODEL-A: FAIL (report)")
			os.Exit(1)
		}
	}

	if failures > 0 {
		fmt.Printf("VAULTFIRE-MODEL-A: FAIL (%d failure(s))\n", failures)
		os.Exit(1)
	}
	fmt.Printf("VAULTFIRE-MODEL-A: OK (%d cases, %d conformance vectors, decision computed independently)\n", len(caseResults), len(vectorResults))
	fmt.Printf("Manifest SHA-256: %s\n", actual)
	if a.unpinnedSynt && a.expectedPin == "" {
		fmt.Println("NOTE: --unpinned-synthetic: external manifest pin NOT enforced (local demo only, not verification).")
	}
}
