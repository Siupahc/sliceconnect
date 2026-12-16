//go:build windows

package vpn

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

const (
	hostsBeginMarker = "# BEGIN SliceConnect"
	hostsEndMarker   = "# END SliceConnect"
)

var (
	hostsMu            sync.Mutex
	dnsapi             = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushDNSCache  = dnsapi.NewProc("DnsFlushResolverCache")
	defaultHostsPathFn = systemHostsPath
)

// hostEntry represents one resolved hostname line to add to the Windows hosts file.
type hostEntry struct {
	IP    string
	Names []string
}

func systemHostsPath() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "drivers", "etc", "hosts")
}

// CleanupHosts removes any SliceConnect-managed block from the Windows hosts file.
// Safe to call at startup (after an unclean exit) and on tunnel teardown.
func CleanupHosts() error {
	hostsMu.Lock()
	defer hostsMu.Unlock()
	changed, err := updateHostsFile(defaultHostsPathFn(), nil)
	if err == nil && changed {
		procFlushDNSCache.Call()
	}
	return err
}

// applyHostsEntriesIf writes entries into the Windows hosts file while holding hostsMu,
// only if allow() returns true (preventing a late DNS callback from writing after teardown).
func applyHostsEntriesIf(entries []hostEntry, allow func() bool) (bool, error) {
	if len(entries) == 0 {
		return false, nil
	}
	hostsMu.Lock()
	defer hostsMu.Unlock()
	if allow != nil && !allow() {
		return false, nil
	}
	changed, err := updateHostsFile(defaultHostsPathFn(), entries)
	if err == nil && changed {
		procFlushDNSCache.Call()
	}
	return changed, err
}

func updateHostsFile(path string, entries []hostEntry) (bool, error) {
	orig, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}

	updated := renderHostsContent(orig, entries)
	if bytes.Equal(orig, updated) {
		return false, nil
	}

	// Write in-place (truncate) rather than renaming a temp file so the system hosts file
	// keeps its NTFS ACLs and triggers Dnscache's file watcher cleanly.
	if err := os.WriteFile(path, updated, 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func renderHostsContent(orig []byte, entries []hostEntry) []byte {
	eol := "\r\n"
	if len(orig) > 0 && !bytes.Contains(orig, []byte("\r\n")) && bytes.Contains(orig, []byte("\n")) {
		eol = "\n"
	}

	cleaned := stripManagedBlock(string(orig), eol)
	if len(entries) == 0 {
		return []byte(cleaned)
	}

	var b strings.Builder
	b.WriteString(cleaned)
	if cleaned != "" && !strings.HasSuffix(cleaned, eol) {
		b.WriteString(eol)
	}
	b.WriteString(hostsBeginMarker)
	b.WriteString(eol)
	for _, e := range entries {
		if e.IP == "" || len(e.Names) == 0 {
			continue
		}
		b.WriteString(e.IP)
		for _, name := range e.Names {
			b.WriteByte(' ')
			b.WriteString(name)
		}
		b.WriteString(eol)
	}
	b.WriteString(hostsEndMarker)
	b.WriteString(eol)
	return []byte(b.String())
}

// stripManagedBlock removes all well-formed "# BEGIN SliceConnect" ... "# END SliceConnect"
// sections without altering any surrounding user lines. An unterminated BEGIN marker is left
// intact so user entries are never accidentally dropped.
func stripManagedBlock(content, eol string) string {
	if content == "" || !strings.Contains(content, hostsBeginMarker) {
		return content
	}

	norm := strings.ReplaceAll(content, "\r\n", "\n")
	hasTrailingLF := strings.HasSuffix(norm, "\n")
	lines := strings.Split(strings.TrimSuffix(norm, "\n"), "\n")

	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == hostsBeginMarker {
			endIdx := -1
			for j := i + 1; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) == hostsEndMarker {
					endIdx = j
					break
				}
			}
			if endIdx != -1 {
				i = endIdx
				continue
			}
		}
		out = append(out, lines[i])
	}

	if len(out) == 0 {
		return ""
	}
	res := strings.Join(out, eol)
	if hasTrailingLF {
		res += eol
	}
	return res
}
