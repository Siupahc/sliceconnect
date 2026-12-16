//go:build windows

package vpn

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostsFileLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	initial := "# System hosts\r\n127.0.0.1 localhost\r\n"
	if err := os.WriteFile(path, []byte(initial), 0o644); err != nil {
		t.Fatalf("write initial: %v", err)
	}

	entries := []hostEntry{
		{IP: "10.42.1.5", Names: []string{"WORKSTATION-01", "WORKSTATION-01.corp.local"}},
		{IP: "10.42.3.10", Names: []string{"app.corp.local"}},
	}

	changed, err := updateHostsFile(path, entries)
	if err != nil || !changed {
		t.Fatalf("first updateHostsFile = (%v, %v), want (true, nil)", changed, err)
	}

	gotBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read after add: %v", err)
	}
	got := string(gotBytes)
	want := initial +
		"# BEGIN SliceConnect\r\n" +
		"10.42.1.5 WORKSTATION-01 WORKSTATION-01.corp.local\r\n" +
		"10.42.3.10 app.corp.local\r\n" +
		"# END SliceConnect\r\n"
	if got != want {
		t.Fatalf("after add:\ngot:\n%q\nwant:\n%q", got, want)
	}

	// Re-applying identical entries must be a no-op.
	changed, err = updateHostsFile(path, entries)
	if err != nil || changed {
		t.Fatalf("idempotent updateHostsFile = (%v, %v), want (false, nil)", changed, err)
	}

	// Replacing entries must not duplicate the managed block.
	changed, err = updateHostsFile(path, []hostEntry{{IP: "10.42.9.9", Names: []string{"new.corp.local"}}})
	if err != nil || !changed {
		t.Fatalf("replace updateHostsFile = (%v, %v), want (true, nil)", changed, err)
	}
	gotBytes, _ = os.ReadFile(path)
	if strings.Count(string(gotBytes), hostsBeginMarker) != 1 || !strings.Contains(string(gotBytes), "10.42.9.9 new.corp.local") {
		t.Fatalf("unexpected content after replace: %q", string(gotBytes))
	}

	// Cleanup restores the exact original content.
	changed, err = updateHostsFile(path, nil)
	if err != nil || !changed {
		t.Fatalf("cleanup updateHostsFile = (%v, %v), want (true, nil)", changed, err)
	}
	gotBytes, _ = os.ReadFile(path)
	if string(gotBytes) != initial {
		t.Fatalf("after cleanup:\ngot:  %q\nwant: %q", string(gotBytes), initial)
	}

	// Second cleanup is a no-op.
	changed, err = updateHostsFile(path, nil)
	if err != nil || changed {
		t.Fatalf("second cleanup = (%v, %v), want (false, nil)", changed, err)
	}
}

func TestHostsFilePreservesLFAndUnterminatedMarker(t *testing.T) {
	// LF line endings are preserved.
	orig := "127.0.0.1 localhost\n"
	got := string(renderHostsContent([]byte(orig), []hostEntry{{IP: "10.0.0.1", Names: []string{"box"}}}))
	if strings.Contains(got, "\r\n") {
		t.Fatalf("expected LF line endings to be preserved: %q", got)
	}

	// An unterminated BEGIN marker must not wipe subsequent user lines.
	broken := "127.0.0.1 localhost\n# BEGIN SliceConnect\n10.1.2.3 user-entry\n"
	if got := stripManagedBlock(broken, "\n"); got != broken {
		t.Fatalf("unterminated block altered user lines:\ngot:  %q\nwant: %q", got, broken)
	}
}
