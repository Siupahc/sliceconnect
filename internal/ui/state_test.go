//go:build windows

package ui

import "testing"

type fakeStopper struct{ stopped int }

func (f *fakeStopper) Stop() bool {
	f.stopped++
	return true
}

func TestConnTrackerGenerationIsolation(t *testing.T) {
	var tr connTracker

	gen1, _, ok := tr.begin()
	if !ok || tr.currentState() != stateAuthenticating {
		t.Fatalf("begin gen1 failed: ok=%v state=%v", ok, tr.currentState())
	}

	// Cancel gen1 before a session attaches, then immediately start gen2 once finished.
	stopGen, cancel1, sess1, done1, initiated := tr.requestStop(0)
	if !initiated || stopGen != gen1 || sess1 != nil || done1 == nil {
		t.Fatalf("requestStop gen1 unexpected: initiated=%v stopGen=%d sess=%v done=%v", initiated, stopGen, sess1, done1)
	}
	if tr.currentState() != stateDisconnecting {
		t.Fatalf("expected stateDisconnecting, got %v", tr.currentState())
	}
	cancel1()

	// While disconnecting, late transitions and second stop initiations must be blocked.
	if tr.setState(gen1, stateConnected) {
		t.Fatal("setState during stateDisconnecting should be rejected")
	}
	if tr.attachSession(gen1, &fakeStopper{}) {
		t.Fatal("attachSession during stateDisconnecting should be rejected")
	}
	if _, _, _, doneAgain, initAgain := tr.requestStop(0); initAgain || doneAgain != done1 {
		t.Fatalf("second requestStop should not re-initiate and must return same done chan")
	}
	if _, _, ok := tr.begin(); ok {
		t.Fatal("begin during stateDisconnecting should be rejected")
	}

	finished, wasStopping, wasConnected := tr.finish(gen1)
	if !finished || !wasStopping || wasConnected {
		t.Fatalf("finish(gen1) = (%v, %v, %v), want (true, true, false)", finished, wasStopping, wasConnected)
	}
	select {
	case <-done1:
	default:
		t.Fatal("done1 channel should be closed after finish(gen1)")
	}

	gen2, _, ok := tr.begin()
	if !ok || gen2 <= gen1 {
		t.Fatalf("begin gen2 failed: ok=%v gen2=%d", ok, gen2)
	}

	// Stale callbacks from gen1 must be ignored and must not affect gen2.
	if tr.setState(gen1, stateConnected) {
		t.Fatal("stale setState(gen1) should be rejected")
	}
	if tr.attachSession(gen1, &fakeStopper{}) {
		t.Fatal("stale attachSession(gen1) should be rejected")
	}
	if ok, _, _ := tr.finish(gen1); ok {
		t.Fatal("stale finish(gen1) should be rejected")
	}
	if _, _, _, _, initiated := tr.requestStop(gen1); initiated {
		t.Fatal("stale requestStop(gen1) should be rejected")
	}
	if tr.currentState() != stateAuthenticating {
		t.Fatalf("gen2 state was corrupted: %v", tr.currentState())
	}

	// Valid gen2 lifecycle.
	s2 := &fakeStopper{}
	if !tr.setState(gen2, stateConnecting) || !tr.attachSession(gen2, s2) || !tr.setState(gen2, stateConnected) {
		t.Fatal("gen2 transitions failed")
	}
	if _, _, sess, _, initiated := tr.requestStop(gen2); !initiated || sess != s2 {
		t.Fatal("requestStop(gen2) failed")
	}
	if ok, wasStopping, wasConnected := tr.finish(gen2); !ok || !wasStopping || !wasConnected || tr.currentState() != stateDisconnected {
		t.Fatalf("finish(gen2) unexpected: ok=%v wasStopping=%v wasConnected=%v state=%v", ok, wasStopping, wasConnected, tr.currentState())
	}
}

func TestPickRDPTarget(t *testing.T) {
	resolved := map[string]string{
		"HOST-B": "10.0.0.2",
		"HOST-A": "10.0.0.1",
	}

	// Default uses only the first target.
	if got, err := pickRDPTarget("", []string{"HOST-A", "HOST-B"}, resolved); err != nil || got != "10.0.0.1" {
		t.Fatalf("default first target = (%q, %v), want 10.0.0.1", got, err)
	}

	// Failed first target must NOT silently fall back to HOST-B.
	if got, err := pickRDPTarget("", []string{"MISSING-HOST", "HOST-B"}, resolved); err != nil || got != "" {
		t.Fatalf("missing first target = (%q, %v), want empty", got, err)
	}

	// CIDR first target returns empty (no random fallback).
	if got, err := pickRDPTarget("", []string{"10.42.0.0/16", "HOST-B"}, resolved); err != nil || got != "" {
		t.Fatalf("CIDR first target = (%q, %v), want empty", got, err)
	}

	// Explicit RDP host selects that host (case-insensitive).
	if got, err := pickRDPTarget("host-b", []string{"10.42.0.0/16", "HOST-B"}, resolved); err != nil || got != "10.0.0.2" {
		t.Fatalf("explicit RDP host = (%q, %v), want 10.0.0.2", got, err)
	}

	// Explicit RDP host that failed DNS returns an error rather than connecting elsewhere.
	if _, err := pickRDPTarget("TYPO-HOST", []string{"HOST-A"}, resolved); err == nil {
		t.Fatal("expected error for unresolved explicit RDP host")
	}

	// Direct IPv4 RDP host is accepted as-is.
	if got, err := pickRDPTarget("10.42.9.9", []string{"10.42.0.0/16"}, nil); err != nil || got != "10.42.9.9" {
		t.Fatalf("direct IPv4 RDP host = (%q, %v), want 10.42.9.9", got, err)
	}
}

func TestSummarizeTargets(t *testing.T) {
	cases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"", "Hosts, *.domains (split-DNS), IPs, or CIDRs", false},
		{"*.example.com", "1 domain (split-DNS)", false},
		{"WORKSTATION-01, *.example.com, 10.42.1.5, 10.42.0.0/16", "1 host | 1 domain (split-DNS) | 1 IP | 1 subnet", false},
		{"*.com", `invalid wildcard domain: "*.com" (use e.g. *.corp.local)`, true},
	}
	for _, tc := range cases {
		got, isErr := summarizeTargets(tc.raw)
		if isErr != tc.wantErr || got != tc.want {
			t.Errorf("summarizeTargets(%q) = (%q, %v), want (%q, %v)", tc.raw, got, isErr, tc.want, tc.wantErr)
		}
	}
}
