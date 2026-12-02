package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestJSONOracleUsesFieldValueInsteadOfReflectedMarker(t *testing.T) {
	c := fixture(t)
	c.PoC.HTTP.ProofContains = ""
	c.PoC.HTTP.Oracle = &ResponseOracle{Kind: "json_value", Pointer: "/owner/id", Equals: json.RawMessage(`"victim"`)}
	if !validHTTPContract(c.PoC.HTTP) {
		t.Fatal("JSON oracle rejected")
	}
	for _, tc := range []struct{ name, baseline, attack, outcome string }{
		{"expected field", `{"owner":{"id":"self"}}`, `{"owner":{"id":"victim"}}`, "oracle_matched"},
		{"reflected elsewhere", `{"owner":{"id":"self"}}`, `{"owner":{"id":"self"},"echo":"victim"}`, "not_reproduced"},
		{"positive baseline", `{"owner":{"id":"victim"}}`, `{"owner":{"id":"victim"}}`, "not_reproduced"},
		{"duplicate field", `{"owner":{"id":"self"}}`, `{"owner":{"id":"self","id":"victim"}}`, "blocked"},
		{"trailing JSON", `{"owner":{"id":"self"}}`, `{"owner":{"id":"victim"}} {}`, "blocked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("name") == "hello.txt" {
					fmt.Fprint(w, tc.baseline)
				} else {
					fmt.Fprint(w, tc.attack)
				}
			}))
			defer s.Close()
			e, err := RunHTTP(t.Context(), &c, s.URL)
			if err != nil || e.Outcome != tc.outcome {
				t.Fatalf("%+v %v", e, err)
			}
			key := "test-only-execution-key-at-least-32-bytes"
			if err = SignExecution(e, key); err != nil {
				t.Fatal(err)
			}
			if err = VerifyExecution(*e, &c, key); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestJSONPointerAndClosedPredicate(t *testing.T) {
	p := &HTTPPoC{Oracle: &ResponseOracle{Kind: "json_value", Pointer: "/a~1b/~0key/0", Equals: json.RawMessage(`null`)}}
	matched, err := responseMatches(p, []byte(`{"a/b":{"~key":[null]}}`))
	if err != nil || !matched {
		t.Fatalf("pointer escaping failed: %v %v", matched, err)
	}
	p.ProofContains = "another predicate"
	if validResponseOracle(p) {
		t.Fatal("ambiguous predicates accepted")
	}
	p.ProofContains = ""
	p.Oracle.Pointer = "/bad~2escape"
	if validResponseOracle(p) {
		t.Fatal("invalid pointer escape accepted")
	}
	p.Oracle.Pointer = ""
	p.Oracle.Equals = json.RawMessage(`{"a":1,"a":2}`)
	if validResponseOracle(p) {
		t.Fatal("ambiguous expected JSON accepted")
	}
}
