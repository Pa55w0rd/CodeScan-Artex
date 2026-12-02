package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Two HTTP servers on the same host reproduce browser cookie sharing across
// ports. Tokens and keys are fixture-only; this never reads production secrets.
func TestSSEExplicitTokenOverridesOtherPortCookie(t *testing.T) {
	localKey := []byte("local-fixture-key-1234567890123456")
	foreignKey := []byte("other-fixture-key-1234567890123456")
	user := &db.User{ID: 17, Username: "fixture", Enabled: true}
	localToken, err := signJWT(localKey, user)
	if err != nil {
		t.Fatal(err)
	}
	foreignToken, err := signJWT(foreignKey, user)
	if err != nil {
		t.Fatal(err)
	}
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "artex_token", Value: foreignToken, Path: "/"})
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := parseJWT(extractToken(r), localKey); err != nil {
			writeErr(w, http.StatusUnauthorized, "fixture credential rejected")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, ": connected\n\n")
	}))
	defer local.Close()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(other.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	localURL, _ := url.Parse(local.URL)
	if len(jar.Cookies(localURL)) != 1 {
		t.Fatal("fixture failed to reproduce a cookie shared across ports")
	}
	request, _ := http.NewRequest("GET", local.URL+"/api/auth/me", nil)
	request.Header.Set("Authorization", "Bearer "+localToken)
	resp, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal("ordinary bearer-authenticated API failed", resp.StatusCode)
	}
	t.Log("ordinary bearer-authenticated API: 200")
	request, _ = http.NewRequest("GET", local.URL+"/api/exploration/activity/stream?task=fixture&token="+url.QueryEscape(localToken), nil)
	resp, err = client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal("SSE explicit token was shadowed by another port's cookie", resp.StatusCode)
	}
	t.Log("SSE with the same local token and the other port's cookie: 200")
}

func TestAuthCredentialPrecedenceAndCookieCompatibility(t *testing.T) {
	for _, tc := range []struct{ name, header, query, dedicated, legacy, want string }{
		{"header", "Bearer explicit-header", "query", "dedicated", "legacy", "explicit-header"},
		{"sse_query", "", "explicit-query", "dedicated", "legacy", "explicit-query"},
		{"dedicated_cookie", "", "", "dedicated", "legacy", "dedicated"},
		{"legacy_client", "", "", "", "legacy", "legacy"},
		{"empty_query", "", "", "dedicated", "", "dedicated"},
		{"anonymous", "", "", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/api/exploration/activity/stream?token="+url.QueryEscape(tc.query), nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			if tc.dedicated != "" {
				r.AddCookie(&http.Cookie{Name: authCookieName, Value: tc.dedicated})
			}
			if tc.legacy != "" {
				r.AddCookie(&http.Cookie{Name: "artex_token", Value: tc.legacy})
			}
			if extractToken(r) != tc.want {
				t.Fatal("credential source precedence changed")
			}
		})
	}
	// Explicit invalid credentials must not fall back to a valid ambient cookie.
	key := []byte("fixture-valid-cookie-key-12345678")
	token, err := signJWT(key, &db.User{ID: 17, Username: "fixture", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{jwtKey: key}
	for _, via := range []string{"header", "query"} {
		r := httptest.NewRequest("GET", "/api/auth/me", nil)
		r.AddCookie(&http.Cookie{Name: authCookieName, Value: token})
		if via == "header" {
			r.Header.Set("Authorization", "Bearer invalid-fixture")
		} else {
			r.URL.RawQuery = "token=invalid-fixture"
		}
		w := httptest.NewRecorder()
		s.requireAuth(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
			t.Fatal("invalid explicit token reached account lookup/handler")
		})).ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatal("invalid explicit token did not fail closed", via, w.Code)
		}
	}
}

func TestSSEAuthReplayLiveDeliveryAndIsolation(t *testing.T) {
	s, finding, _ := trafficEvidenceServer(t)
	t.Cleanup(func() { s.m.pg.DeleteFinding(finding.FindingID) })
	row, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil || row.TaskID == nil {
		t.Fatal(err)
	}
	id := fmt.Sprint(*row.TaskID)
	task := s.m.ResolveTask(id)
	segment := 4
	other, err := s.m.CreateTask("other SSE fixture", "", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.m.pg.DeleteTask(mustTaskID(t, other.ID)) })
	first, err := task.Store.AppendActivity(db.Activity{Worker: "mainagent", MainSeg: &segment, Kind: "text", Summary: "session-five-first"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = other.Store.AppendActivity(db.Activity{Worker: "mainagent", Kind: "text", Summary: "other-task-private"}); err != nil {
		t.Fatal(err)
	}
	second, err := task.Store.AppendActivity(db.Activity{Worker: "mainagent", MainSeg: &segment, Kind: "text", Summary: "session-five-second"})
	if err != nil {
		t.Fatal(err)
	}
	token := testAdminToken(t, s)
	foreign, err := signJWT([]byte("other-port-fixture-key-1234567890"), &db.User{ID: 17, Username: "foreign", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(server.URL)
	jar.SetCookies(u, []*http.Cookie{{Name: "artex_token", Value: foreign, Path: "/"}})
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	open := func(since int64, lastID string, explicit bool) *http.Response {
		t.Helper()
		path := server.URL + "/api/exploration/activity/stream?task=" + id + "&since=" + strconv.FormatInt(since, 10)
		if explicit {
			path += "&token=" + url.QueryEscape(token)
		}
		r, _ := http.NewRequest("GET", path, nil)
		if lastID != "" {
			r.Header.Set("Last-Event-ID", lastID)
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			t.Fatal("SSE authentication failed", resp.StatusCode)
		}
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			resp.Body.Close()
			t.Fatal("SSE content type missing")
		}
		return resp
	}
	read := func(scanner *bufio.Scanner) (int64, string) {
		t.Helper()
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "data: ") {
				var frame struct {
					Seq     int64  `json:"seq"`
					Summary string `json:"summary"`
					Worker  string `json:"worker"`
					MainSeg *int   `json:"main_seg"`
				}
				if err := json.Unmarshal([]byte(strings.TrimPrefix(scanner.Text(), "data: ")), &frame); err != nil {
					t.Fatal(err)
				}
				if frame.Worker != "mainagent" || frame.MainSeg == nil || *frame.MainSeg != segment {
					t.Fatal("main session five routing metadata changed", frame.Worker, frame.MainSeg)
				}
				return frame.Seq, frame.Summary
			}
		}
		t.Fatal("missing SSE event", scanner.Err())
		return 0, ""
	}
	resp := open(0, "", true)
	defer resp.Body.Close()
	scanner := bufio.NewScanner(resp.Body)
	seq, summary := read(scanner)
	if seq != first || summary != "session-five-first" {
		t.Fatal("wrong first replay event", seq, summary)
	}
	seq, summary = read(scanner)
	if seq != second || summary != "session-five-second" {
		t.Fatal("replay leaked another task or lost current session", seq, summary)
	}
	resp.Body.Close()
	resp = open(0, strconv.FormatInt(first, 10), true)
	defer resp.Body.Close()
	seq, summary = read(bufio.NewScanner(resp.Body))
	resp.Body.Close()
	if seq != second || summary != "session-five-second" {
		t.Fatal("Last-Event-ID did not override stale query cursor", seq, summary)
	}
	resp = open(second, "", true)
	defer resp.Body.Close()
	live := s.engine.emitActivity(task, db.Activity{Worker: "mainagent", MainSeg: &segment, Kind: "text", Summary: "session-five-live"})
	seq, summary = read(bufio.NewScanner(resp.Body))
	resp.Body.Close()
	if seq != live.ID || summary != "session-five-live" {
		t.Fatal("live delivery failed", seq, summary)
	}
	jar.SetCookies(u, []*http.Cookie{{Name: authCookieName, Value: token, Path: "/"}})
	resp = open(0, "", false)
	defer resp.Body.Close()
	seq, summary = read(bufio.NewScanner(resp.Body))
	resp.Body.Close()
	if seq != first || summary != "session-five-first" {
		t.Fatal("dedicated cookie authentication failed")
	}
	for _, cookie := range jar.Cookies(u) {
		if cookie.Name == "artex_token" && cookie.Value != foreign {
			t.Fatal("another service's cookie was overwritten")
		}
	}
}
