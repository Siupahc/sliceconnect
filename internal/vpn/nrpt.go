//go:build windows

package vpn

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	nrptBaseLocal         = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptBaseGP            = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	nrptKeyPrefix         = "SliceConnect-"
	nrptOverrideDNS       = 0x8
	nrptMaxDomainsPerRule = 50
	regOptionVolatile     = 0x00000001
	rpForce               = 0x00000001
)

var (
	nrptMu              sync.Mutex
	dnsapi              = windows.NewLazySystemDLL("dnsapi.dll")
	procFlushDNSCache   = dnsapi.NewProc("DnsFlushResolverCache")
	advapi32            = windows.NewLazySystemDLL("advapi32.dll")
	procRegCreateKeyExW = advapi32.NewProc("RegCreateKeyExW")
	userenv             = windows.NewLazySystemDLL("userenv.dll")
	procRefreshPolicyEx = userenv.NewProc("RefreshPolicyEx")
)

// CleanupNRPT deletes all SliceConnect-managed Windows NRPT rules across local and Group Policy
// stores, then notifies Dnscache. Safe to call at startup after an unclean exit.
func CleanupNRPT() error {
	return cleanupNRPTByPrefix(nrptKeyPrefix)
}

func cleanupSessionNRPT(sessionID string) error {
	return cleanupNRPTByPrefix(nrptKeyPrefix + sessionID + "-")
}

func cleanupNRPTByPrefix(prefix string) error {
	nrptMu.Lock()
	defer nrptMu.Unlock()

	removedLocal, errLocal := deleteManagedNRPTKeys(nrptBaseLocal, prefix)
	removedGP, errGP := deleteManagedNRPTKeys(nrptBaseGP, prefix)

	if removedLocal+removedGP > 0 {
		notifyDNSClient(removedGP > 0)
	}
	if errLocal != nil {
		return errLocal
	}
	return errGP
}

// applyNRPTRulesIf installs volatile Windows NRPT split-DNS rules for sessionID pointing
// namespaces to dnsServer while holding nrptMu, only if allow() returns true.
func applyNRPTRulesIf(sessionID, dnsServer string, namespaces []string, allow func() bool) (int, error) {
	cleaned := expandNRPTNamespaces(namespaces)
	if len(cleaned) == 0 {
		return 0, nil
	}

	nrptMu.Lock()
	defer nrptMu.Unlock()
	if !allow() {
		return 0, nil
	}

	prefix := nrptKeyPrefix + sessionID + "-"
	bases := []string{nrptBaseLocal}
	useGP := groupPolicyNRPTExists()
	if useGP {
		bases = append(bases, nrptBaseGP)
	}

	chunks := chunkStrings(cleaned, nrptMaxDomainsPerRule)
	for _, base := range bases {
		if _, err := deleteManagedNRPTKeys(base, prefix); err != nil {
			return 0, err
		}
		if err := ensureNRPTBase(base); err != nil {
			return 0, err
		}
		for i, chunk := range chunks {
			subKey := fmt.Sprintf(`%s\%s%d`, base, prefix, i)
			if err := writeVolatileNRPTRule(subKey, dnsServer, chunk); err != nil {
				_, _ = deleteManagedNRPTKeys(nrptBaseLocal, prefix)
				if useGP {
					_, _ = deleteManagedNRPTKeys(nrptBaseGP, prefix)
				}
				return 0, err
			}
		}
	}

	notifyDNSClient(useGP)
	return len(cleaned), nil
}

func ensureNRPTBase(base string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, base, registry.CREATE_SUB_KEY)
	if err != nil {
		return fmt.Errorf("ensure NRPT base key %q: %w", base, err)
	}
	return k.Close()
}

// writeVolatileNRPTRule creates a REG_OPTION_VOLATILE NRPT subkey so Windows automatically
// removes it on reboot even if SliceConnect crashes or loses power.
func writeVolatileNRPTRule(subKey, dnsServer string, names []string) error {
	subKeyPtr, err := windows.UTF16PtrFromString(subKey)
	if err != nil {
		return err
	}

	var (
		handle      windows.Handle
		disposition uint32
	)
	r1, _, _ := procRegCreateKeyExW.Call(
		uintptr(registry.LOCAL_MACHINE),
		uintptr(unsafe.Pointer(subKeyPtr)),
		0,
		0,
		regOptionVolatile,
		registry.SET_VALUE,
		0,
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(&disposition)),
	)
	if r1 != 0 {
		return fmt.Errorf("create volatile NRPT key %q: %w", subKey, windows.Errno(r1))
	}
	key := registry.Key(handle)
	defer func() { _ = key.Close() }()

	if err := key.SetDWordValue("Version", 1); err != nil {
		return err
	}
	if err := key.SetStringsValue("Name", names); err != nil {
		return err
	}
	if err := key.SetStringValue("GenericDNSServers", dnsServer); err != nil {
		return err
	}
	return key.SetDWordValue("ConfigOptions", nrptOverrideDNS)
}

func deleteManagedNRPTKeys(basePath, prefix string) (int, error) {
	base, err := registry.OpenKey(registry.LOCAL_MACHINE, basePath, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("open NRPT base key %q: %w", basePath, err)
	}
	names, err := base.ReadSubKeyNames(0)
	_ = base.Close()
	if err != nil {
		return 0, fmt.Errorf("enumerate NRPT keys in %q: %w", basePath, err)
	}

	removed := 0
	for _, name := range names {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		if err := registry.DeleteKey(registry.LOCAL_MACHINE, basePath+`\`+name); err != nil && !errors.Is(err, registry.ErrNotExist) {
			return removed, fmt.Errorf("delete NRPT key %q: %w", name, err)
		}
		removed++
	}
	return removed, nil
}

// groupPolicyNRPTExists reports whether the Group Policy DnsPolicyConfig key exists
// (even when empty, Windows ignores local DnsPolicyConfig when the GP key is present).
func groupPolicyNRPTExists() bool {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptBaseGP, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = key.Close()
	return true
}

func notifyDNSClient(refreshGP bool) {
	if refreshGP {
		procRefreshPolicyEx.Call(1, rpForce)
	}
	if scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT); err == nil {
		if name, err := windows.UTF16PtrFromString("Dnscache"); err == nil {
			if svc, err := windows.OpenService(scm, name, windows.SERVICE_PAUSE_CONTINUE); err == nil {
				var status windows.SERVICE_STATUS
				_ = windows.ControlService(svc, windows.SERVICE_CONTROL_PARAMCHANGE, &status)
				_ = windows.CloseServiceHandle(svc)
			}
		}
		_ = windows.CloseServiceHandle(scm)
	}
	procFlushDNSCache.Call()
}

// expandNRPTNamespaces normalizes, deduplicates, and filters NRPT namespaces.
// Single-label names without a dot are excluded (Windows treats them as broad prefix rules),
// and wildcard suffixes (".example.com") also emit their exact apex ("example.com").
func expandNRPTNamespaces(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	add := func(ns string) {
		if _, dup := seen[ns]; dup {
			return
		}
		seen[ns] = struct{}{}
		out = append(out, ns)
	}
	for _, raw := range in {
		ns := strings.ToLower(strings.TrimSpace(raw))
		ns = strings.TrimSuffix(ns, ".")
		if ns == "" || ns == "." {
			continue
		}
		if strings.HasPrefix(ns, ".") {
			apex := strings.TrimPrefix(ns, ".")
			if !strings.Contains(apex, ".") {
				continue
			}
			add(ns)
			add(apex)
			continue
		}
		if !strings.Contains(ns, ".") {
			continue
		}
		add(ns)
	}
	return out
}

func chunkStrings(in []string, size int) [][]string {
	if len(in) == 0 || size <= 0 {
		return nil
	}
	chunks := make([][]string, 0, (len(in)+size-1)/size)
	for i := 0; i < len(in); i += size {
		end := min(i+size, len(in))
		chunks = append(chunks, in[i:end])
	}
	return chunks
}
