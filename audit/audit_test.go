package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) Case {
	t.Helper()
	b, err := os.ReadFile("../examples/audit-demo/case.json")
	if err != nil {
		t.Fatal(err)
	}
	var c Case
	if err = json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	c.Evidence = VerifySources("../examples/audit-demo/source", c.Evidence)
	c.ThreatModel.Evidence = VerifySources("../examples/audit-demo/source", c.ThreatModel.Evidence)
	if err = c.Validate(); err != nil {
		t.Fatal(err)
	}
	if q := c.Assess(); q.State != "poc_generated" {
		t.Fatalf("fixture gaps: %+v model hash=%s", q, Digest(c.ThreatModel))
	}
	return c
}

func TestSourceGroundingRejectsFabricationAndEscape(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("first\r\nreal sink\r\nlast\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	refs := []SourceEvidence{
		{ID: "real", Path: "app.go", StartLine: 2, EndLine: 2, Snippet: "real sink", Verified: true},
		{ID: "fake", Path: "app.go", StartLine: 2, EndLine: 2, Snippet: "imaginary sink", Verified: true},
		{ID: "range", Path: "app.go", StartLine: 20, EndLine: 20, Snippet: "last", Verified: true},
		{ID: "escape", Path: "../secret", StartLine: 1, EndLine: 1, Snippet: "secret", Verified: true},
		{ID: "abs", Path: filepath.Join(dir, "app.go"), StartLine: 2, EndLine: 2, Snippet: "real sink", Verified: true},
		{ID: "stale", Path: "app.go", StartLine: 2, EndLine: 2, Snippet: "real sink", SHA256: strings.Repeat("0", 64), Verified: true},
	}
	got := VerifySources(dir, refs)
	if !got[0].Verified || len(got[0].SHA256) != 64 {
		t.Fatal(got[0])
	}
	for _, r := range got[1:] {
		if r.Verified || r.Reason == "" {
			t.Fatalf("untrusted citation accepted: %+v", r)
		}
	}
	if !refs[1].Verified {
		t.Fatal("mutated input")
	}
	if VerifySources("", refs)[0].Verified {
		t.Fatal("missing root trusted")
	}
}

func TestSourceSymlinkCannotEscapeRoot(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skip("platform does not permit test symlinks")
	}
	r := VerifySources(dir, []SourceEvidence{{ID: "x", Path: "link", StartLine: 1, EndLine: 1, Snippet: "secret", Verified: true}})
	if r[0].Verified {
		t.Fatal("symlink escaped source root")
	}
}

func TestContractsAndQualityDoNotClaimExecution(t *testing.T) {
	c := fixture(t)
	if c.Assess().State == "reproduced" {
		t.Fatal("generated PoC claimed execution")
	}
	c.PoC = nil
	if q := c.Assess(); q.State != "needs_validation" || len(q.Gaps) == 0 {
		t.Fatal(q)
	}
	c.SourceID = "nonexistent"
	if c.Validate() == nil {
		t.Fatal("dangling source id accepted")
	}
	c = fixture(t)
	c.Evidence = append(c.Evidence, c.Evidence[0])
	if c.Validate() == nil {
		t.Fatal("duplicate evidence id accepted")
	}
	m := fixture(t).ThreatModel
	m.Flows[0].To = "imaginary"
	if m.Validate() == nil {
		t.Fatal("dangling DFD endpoint accepted")
	}
	m = fixture(t).ThreatModel
	if len(m.Gaps()) == 0 {
		t.Fatal("unreviewed categories counted as safe")
	}
}

func TestThreatBindingRequiresSameModelAndRevision(t *testing.T) {
	c := fixture(t)
	m := c.ThreatModel
	if err := BindThreats(&c, m); err != nil {
		t.Fatal(err)
	}
	c.Revision = "new-code"
	if BindThreats(&c, m) == nil {
		t.Fatal("mixed source revisions accepted")
	}
	c = fixture(t)
	c.ThreatIDs = []string{"invented"}
	if BindThreats(&c, m) == nil {
		t.Fatal("invented threat accepted")
	}
	c = fixture(t)
	c.ThreatModelHash = strings.Repeat("0", 64)
	if BindThreats(&c, m) == nil {
		t.Fatal("stale threat model accepted")
	}
}

func proofServer(t *testing.T, baseline, proof string, status int) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		if r.URL.Query().Get("name") == "hello.txt" {
			_, _ = w.Write([]byte(baseline))
		} else {
			_, _ = w.Write([]byte(proof))
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func TestHTTPRunnerRequiresPositiveAndNegativeObservations(t *testing.T) {
	for _, tc := range []struct{ name, baseline, proof, want string }{
		{"positive", "public", "ARTEX_LOCAL_CANARY_c87a416e9b2f", "oracle_matched"},
		{"HTTP200-only", "public", "OK", "not_reproduced"},
		{"marker-in-control", "ARTEX_LOCAL_CANARY_c87a416e9b2f", "ARTEX_LOCAL_CANARY_c87a416e9b2f", "not_reproduced"},
		{"truncated", "public", strings.Repeat("x", MaxResponseBytes+1), "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fixture(t)
			s := proofServer(t, tc.baseline, tc.proof, 200)
			e, err := RunHTTP(t.Context(), &c, s.URL)
			if err != nil {
				t.Fatal(err)
			}
			if e.Outcome != tc.want {
				t.Fatalf("outcome=%s reason=%s", e.Outcome, e.Reason)
			}
			if len(e.Exchanges) != 2 || e.Exchanges[0].BodySHA256 == "" {
				t.Fatal("raw observations missing")
			}
		})
	}
}

func TestRunnerRejectsRemoteTargetsAndOriginOverrides(t *testing.T) {
	c := fixture(t)
	for _, target := range []string{"https://example.org", "http://localhost:8080", "http://192.0.2.1", "http://127.0.0.1/path", "http://user@127.0.0.1", "http://127.0.0.1?x=1"} {
		if _, err := RunHTTP(t.Context(), &c, target); err == nil {
			t.Fatalf("accepted target %s", target)
		}
	}
	c.PoC.HTTP.Attack.Path = "//example.org/"
	if _, err := RunHTTP(t.Context(), &c, "http://127.0.0.1:1"); err == nil {
		t.Fatal("origin override accepted")
	}
	c = fixture(t)
	c.PoC.HTTP.Attack.Headers = map[string]string{"hOsT": "example.org"}
	if _, err := RunHTTP(t.Context(), &c, "http://127.0.0.1:1"); err == nil {
		t.Fatal("Host override accepted")
	}
}

func TestRunnerDoesNotFollowRedirects(t *testing.T) {
	c := fixture(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://example.org", 302) }))
	defer s.Close()
	e, err := RunHTTP(t.Context(), &c, s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if e.Outcome == "reproduced" || e.Exchanges[0].Status != 302 {
		t.Fatal("redirect followed or confirmed")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	e, err = RunHTTP(ctx, &c, s.URL)
	if err != nil || e.Outcome != "blocked" {
		t.Fatalf("cancelled run: %+v %v", e, err)
	}
}

func TestSignedExecutionRejectsTamperingAndStaleCases(t *testing.T) {
	c := fixture(t)
	s := proofServer(t, "public", "ARTEX_LOCAL_CANARY_c87a416e9b2f", 200)
	e, err := RunHTTP(t.Context(), &c, s.URL)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("k", 32)
	if err = SignExecution(e, key); err != nil {
		t.Fatal(err)
	}
	if err = VerifyExecution(*e, &c, key); err != nil {
		t.Fatal(err)
	}
	copy := *e
	copy.Outcome = "blocked"
	if VerifyExecution(copy, &c, key) == nil {
		t.Fatal("tampered execution trusted")
	}
	if VerifyExecution(*e, &c, "") == nil {
		t.Fatal("unsigned execution trusted")
	}
	c.PoC.Expected += " changed"
	if VerifyExecution(*e, &c, key) == nil {
		t.Fatal("old run trusted for changed PoC")
	}
}

func TestCanonicalHashChainAndCaseInvalidation(t *testing.T) {
	if Digest(json.RawMessage(`{"b":2,"a":1}`)) != Digest(json.RawMessage("{\n\"a\":1,\"b\":2}")) {
		t.Fatal("JSONB layout changes digest")
	}
	c := fixture(t)
	raw, _ := json.Marshal(c)
	r := Record{Kind: "finding_case", SubjectID: 5, Revision: 1, Document: raw, ContentHash: Digest(c), Actor: "worker", CreatedAt: "2026-10-27T00:00:00Z"}
	r.EventHash = r.Hash()
	if err := VerifyRecords([]Record{r}); err != nil {
		t.Fatal(err)
	}
	r.Document = json.RawMessage(`{}`)
	if VerifyRecords([]Record{r}) == nil {
		t.Fatal("tampered chain accepted")
	}
}

func TestRawBinaryHeadersAndMaximumRecordRoundTrip(t *testing.T) {
	c := fixture(t)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "first=a; Expires=Wed, 21 Oct 2037 07:28:00 GMT")
		w.Header().Add("Set-Cookie", "second=b")
		body := strings.Repeat("\x00\xff", MaxResponseBytes/2)
		if r.URL.Query().Get("name") != "hello.txt" {
			body = "ARTEX_LOCAL_CANARY_c87a416e9b2f" + body[29:]
		}
		_, _ = w.Write([]byte(body))
	}))
	defer s.Close()
	e, err := RunHTTP(t.Context(), &c, s.URL)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Exchanges[0].Headers.Values("Set-Cookie")) != 2 {
		t.Fatal("duplicate headers lost")
	}
	raw, err := base64.StdEncoding.DecodeString(e.Exchanges[0].BodyBase64)
	if err != nil || len(raw) != MaxResponseBytes || raw[1] != 0xff {
		t.Fatal("raw bytes changed")
	}
	if err = SignExecution(e, strings.Repeat("k", 32)); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 4<<20 {
		t.Fatal("runner output exceeds import size limit")
	}
	var roundTrip Execution
	if err = json.Unmarshal(b, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if err = VerifyExecution(roundTrip, &c, strings.Repeat("k", 32)); err != nil {
		t.Fatal(err)
	}
}

func TestPoCQualityRejectsEmptyAndMalformedPayloads(t *testing.T) {
	for _, mutate := range []func(*PoC){
		func(p *PoC) { p.Environment = []string{" "} },
		func(p *PoC) { p.Kind = "code"; p.Artifact = ""; p.HTTP = &HTTPPoC{} },
		func(p *PoC) { p.HTTP = &HTTPPoC{} },
		func(p *PoC) { p.HTTP.Attack.Path = "//example.org" },
		func(p *PoC) { p.HTTP.Attack.Path = "/path#fragment" },
	} {
		c := fixture(t)
		mutate(c.PoC)
		if c.Assess().State != "needs_validation" {
			t.Fatal("malformed PoC counted as ready")
		}
	}
}
