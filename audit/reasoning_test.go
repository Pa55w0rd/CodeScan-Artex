package audit

import "testing"

func TestReasoningRequiresCausalContinuityAndCounterEvidence(t *testing.T) {
	c := fixture(t)
	fingerprint := c.Fingerprint()
	c.Impact = "a rewritten explanation"
	if fingerprint == "" || c.Fingerprint() != fingerprint {
		t.Fatal("wording changed root-cause identity")
	}
	c.Reasoning.Steps[0].ToID = c.SinkID
	if c.Assess().State != "needs_validation" {
		t.Fatal("discontinuous reasoning was accepted")
	}
	c = fixture(t)
	c.Reasoning.CounterChecks[0].Outcome = "unknown"
	if c.Assess().State != "needs_validation" {
		t.Fatal("unknown counter-evidence was closed")
	}
	c.Reasoning.CounterChecks[0].Outcome = "refutes_claim"
	if c.Assess().State != "needs_validation" {
		t.Fatal("refuted claim was still complete")
	}
	c = fixture(t)
	c.Reasoning.Unknowns = []string{"decisive external policy is unavailable"}
	if c.Assess().State != "needs_validation" {
		t.Fatal("decisive unknown was ignored")
	}
	c.Reasoning.CounterChecks[0].EvidenceIDs = []string{"invented"}
	if c.Validate() == nil {
		t.Fatal("counter-check accepted fabricated references")
	}
	c = fixture(t)
	c.Reasoning = nil
	if c.Validate() != nil || c.Assess().State != "needs_validation" {
		t.Fatal("legacy case was lost or silently promoted")
	}
}
