//go:build windows

package vpn

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// configureWintunInterface configures IPv4 /32, MTU, search domains, and disables DAD via
// WinIPCfg so Wintun is immediately Preferred and routable without installing 0.0.0.0/0.
func configureWintunInterface(ifIdx int, vpnAddr netip.Addr, mtu int, searchDomains []string) error {
	luid, err := winipcfg.LUIDFromIndex(uint32(ifIdx))
	if err != nil {
		return err
	}
	ipif, err := luid.IPInterface(windows.AF_INET)
	if err != nil {
		return err
	}
	ipif.RouterDiscoveryBehavior = winipcfg.RouterDiscoveryDisabled
	ipif.DadTransmits = 0
	ipif.NLMTU = uint32(mtu)
	ipif.UseAutomaticMetric = false
	ipif.Metric = 5
	if err := ipif.Set(); err != nil {
		return err
	}
	if err := luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.PrefixFrom(vpnAddr, 32)}); err != nil {
		return err
	}
	if len(searchDomains) > 0 {
		if err := luid.SetDNS(windows.AF_INET, nil, searchDomains); err != nil {
			return err
		}
	}
	return nil
}

func addRoute(ifIdx int, prefix netip.Prefix) error {
	luid, err := winipcfg.LUIDFromIndex(uint32(ifIdx))
	if err != nil {
		return err
	}
	err = luid.AddRoute(prefix.Masked(), netip.IPv4Unspecified(), 5)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return nil
	}
	return err
}

func deleteRoute(ifIdx int, prefix netip.Prefix) error {
	luid, err := winipcfg.LUIDFromIndex(uint32(ifIdx))
	if err != nil {
		return err
	}
	return luid.DeleteRoute(prefix.Masked(), netip.IPv4Unspecified())
}

func anyPrefixCovers(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// protectGatewayRoute pins a /32 route to the VPN gateway on the current physical interface
// so a broad target CIDR covering the gateway does not create a routing loop.
func protectGatewayRoute(vpnIfIdx int, gateway netip.Addr) (func(), error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return nil, err
	}

	var (
		best       *winipcfg.MibIPforwardRow2
		bestLen    = -1
		bestMetric uint64
		ifMetrics  = make(map[winipcfg.LUID]uint32)
	)
	for i := range rows {
		r := &rows[i]
		if int(r.InterfaceIndex) == vpnIfIdx {
			continue
		}
		pfx := r.DestinationPrefix.Prefix()
		if !pfx.IsValid() || !pfx.Contains(gateway) {
			continue
		}
		ifMetric, ok := ifMetrics[r.InterfaceLUID]
		if !ok {
			if ipif, err := r.InterfaceLUID.IPInterface(windows.AF_INET); err == nil {
				ifMetric = ipif.Metric
			}
			ifMetrics[r.InterfaceLUID] = ifMetric
		}
		totalMetric := uint64(r.Metric) + uint64(ifMetric)
		bits := pfx.Bits()
		if best == nil || bits > bestLen || (bits == bestLen && totalMetric < bestMetric) {
			best = r
			bestLen = bits
			bestMetric = totalMetric
		}
	}
	if best == nil {
		return nil, errors.New("no physical route found for VPN gateway")
	}
	// Gateway already has a specific /32 host route on a physical interface.
	if bestLen == 32 {
		return func() {}, nil
	}

	gwPrefix := netip.PrefixFrom(gateway, 32)
	nextHop := best.NextHop.Addr()
	physLUID := best.InterfaceLUID

	err = physLUID.AddRoute(gwPrefix, nextHop, 1)
	if errors.Is(err, windows.ERROR_OBJECT_ALREADY_EXISTS) {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	return func() { _ = physLUID.DeleteRoute(gwPrefix, nextHop) }, nil
}

type hostnameRoutePlan struct {
	ifIdx          int
	gwAddr         netip.Addr
	directPrefixes []netip.Prefix
	directHosts    []string
	hostnames      []string
	wildcards      []string
	dnsServers     []netip.Addr
	searchDomains  []string
	logFn          func(string)
}

type hostnameRouteResult struct {
	resolved       map[string]string
	namespaces     []string
	dnsRoutes      []netip.Prefix
	installedCount int
}

// installHostnameRoutes adds Wintun /32 routes for VPN DNS servers, resolves static hostnames
// in parallel within a 10s deadline, installs their /32 routes, and returns the expanded NRPT
// namespaces (FQDN hostnames plus wildcard domains). Temporary DNS routes are cleaned up if no
// NRPT namespaces remain.
func installHostnameRoutes(ctx context.Context, plan hostnameRoutePlan) (hostnameRouteResult, error) {
	resolved := make(map[string]string, len(plan.directHosts)+len(plan.hostnames))
	for _, h := range plan.directHosts {
		resolved[h] = h
	}
	if len(plan.hostnames) == 0 && len(plan.wildcards) == 0 {
		return hostnameRouteResult{resolved: resolved}, nil
	}
	if len(plan.dnsServers) == 0 {
		if len(plan.directPrefixes) > 0 {
			plan.logFn("warning: VPN provided no internal DNS server; skipping hostname and wildcard targets")
			return hostnameRouteResult{resolved: resolved}, nil
		}
		return hostnameRouteResult{}, errors.New("no internal DNS server provided by VPN for hostname/domain targets")
	}

	var dnsRoutes []netip.Prefix
	for _, dnsIP := range plan.dnsServers {
		if plan.gwAddr.IsValid() && dnsIP == plan.gwAddr {
			continue
		}
		p := netip.PrefixFrom(dnsIP, 32)
		if err := addRoute(plan.ifIdx, p); err != nil {
			plan.logFn(fmt.Sprintf("warning: VPN DNS route %s failed: %v", p.String(), err))
		} else {
			dnsRoutes = append(dnsRoutes, p)
		}
	}

	keep := make(map[netip.Prefix]struct{}, len(plan.directPrefixes)+len(plan.hostnames))
	for _, p := range plan.directPrefixes {
		keep[p] = struct{}{}
	}

	namespaces := append([]string(nil), plan.wildcards...)
	installed := 0

	if len(plan.hostnames) > 0 {
		plan.logFn(fmt.Sprintf("Resolving %v via VPN DNS %v...", plan.hostnames, plan.dnsServers))
		dnsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		results := resolveAllHosts(dnsCtx, plan.hostnames, plan.dnsServers, plan.searchDomains)
		cancel()

		for _, res := range results {
			// Register every FQDN (and search-domain expansion for short names) in NRPT even
			// if the initial lookup failed, so the split-DNS proxy can still resolve it later.
			switch {
			case strings.Contains(res.host, "."):
				namespaces = append(namespaces, res.host)
			case res.matchedName != "":
				namespaces = append(namespaces, res.matchedName)
			default:
				for _, cand := range buildSearchCandidates(res.host, plan.searchDomains) {
					if strings.Contains(cand, ".") {
						namespaces = append(namespaces, cand)
					}
				}
			}

			if res.err != nil {
				plan.logFn(fmt.Sprintf("warning: DNS lookup failed for %s (%v)", res.host, res.err))
				continue
			}

			var firstInstalled string
			for _, ip := range res.ips {
				if plan.gwAddr.IsValid() && ip == plan.gwAddr {
					plan.logFn(fmt.Sprintf("warning: skipping %s (%s) because it matches the VPN gateway", res.host, ip))
					continue
				}
				p := netip.PrefixFrom(ip, 32)
				if err := addRoute(plan.ifIdx, p); err != nil {
					plan.logFn(fmt.Sprintf("warning: failed to add route %s (%v)", p.String(), err))
					continue
				}
				keep[p] = struct{}{}
				installed++
				if firstInstalled == "" {
					firstInstalled = ip.String()
				}
				plan.logFn(fmt.Sprintf("route added %s (if=%d)", p.String(), plan.ifIdx))
			}
			if firstInstalled != "" {
				resolved[res.host] = firstInstalled
				plan.logFn(fmt.Sprintf("resolved %s -> %s", res.host, firstInstalled))
			}
		}
	}

	namespaces = expandNRPTNamespaces(namespaces)
	if len(namespaces) == 0 {
		for _, p := range dnsRoutes {
			if _, ok := keep[p]; !ok {
				_ = deleteRoute(plan.ifIdx, p)
			}
		}
		dnsRoutes = nil
	}

	return hostnameRouteResult{
		resolved:       resolved,
		namespaces:     namespaces,
		dnsRoutes:      dnsRoutes,
		installedCount: installed,
	}, nil
}

type hostLookupResult struct {
	host        string
	matchedName string
	ips         []netip.Addr
	err         error
}

func resolveAllHosts(ctx context.Context, hostnames []string, dnsServers []netip.Addr, searchDomains []string) []hostLookupResult {
	results := make([]hostLookupResult, len(hostnames))
	var wg sync.WaitGroup
	for i, host := range hostnames {
		wg.Add(1)
		go func(idx int, h string) {
			defer wg.Done()
			ips, matched, err := resolveHostUntilReady(ctx, h, dnsServers, searchDomains)
			results[idx] = hostLookupResult{host: h, matchedName: matched, ips: ips, err: err}
		}(i, host)
	}
	wg.Wait()
	return results
}

// resolveHostUntilReady retries transient errors while openconnect_mainloop starts pumping
// packets, stopping immediately on an authoritative NXDOMAIN.
func resolveHostUntilReady(ctx context.Context, host string, dnsServers []netip.Addr, searchDomains []string) ([]netip.Addr, string, error) {
	endpoints := dnsEndpoints(dnsServers)
	var lastErr error
	for {
		ips, matched, allNotFound, err := resolveHostViaAddrs(ctx, host, endpoints, searchDomains)
		if err == nil && len(ips) > 0 {
			return ips, matched, nil
		}
		if allNotFound {
			return nil, "", err
		}
		lastErr = err
		select {
		case <-ctx.Done():
			if lastErr != nil {
				return nil, "", lastErr
			}
			return nil, "", ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
}

func dnsEndpoints(dnsServers []netip.Addr) []string {
	out := make([]string, len(dnsServers))
	for i, ip := range dnsServers {
		out[i] = net.JoinHostPort(ip.String(), "53")
	}
	return out
}

type dnsServerResult struct {
	addrs       []netip.Addr
	matchedName string
	allNotFound bool
	err         error
}

// resolveHostViaAddrs queries all VPN DNS endpoints concurrently so an unreachable primary
// DNS server does not stall resolution when a secondary server responds immediately.
func resolveHostViaAddrs(ctx context.Context, host string, endpoints []string, searchDomains []string) ([]netip.Addr, string, bool, error) {
	candidates := buildSearchCandidates(host, searchDomains)
	if len(endpoints) == 0 || len(candidates) == 0 {
		return nil, "", false, errors.New("no IPv4 address found")
	}

	subCtx, cancelSub := context.WithCancel(ctx)
	defer cancelSub()

	ch := make(chan dnsServerResult, len(endpoints))
	for _, serverAddr := range endpoints {
		go func(addr string) {
			ch <- queryDNSServer(subCtx, addr, candidates)
		}(serverAddr)
	}

	var (
		lastErr     error
		allNotFound = true
	)
	for range endpoints {
		res := <-ch
		if len(res.addrs) > 0 {
			return res.addrs, res.matchedName, false, nil
		}
		if !res.allNotFound {
			allNotFound = false
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no IPv4 address found")
	}
	return nil, "", allNotFound, lastErr
}

func queryDNSServer(ctx context.Context, serverAddr string, candidates []string) dnsServerResult {
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(dialCtx context.Context, network, _ string) (net.Conn, error) {
			net4 := "udp4"
			if strings.HasPrefix(network, "tcp") {
				net4 = "tcp4"
			}
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(dialCtx, net4, serverAddr)
		},
	}

	var (
		lastErr     error
		allNotFound = true
	)
	for _, name := range candidates {
		if ctx.Err() != nil {
			return dnsServerResult{err: ctx.Err()}
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err := resolver.LookupIP(lookupCtx, "ip4", name)
		cancel()
		if err != nil {
			lastErr = err
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
				allNotFound = false
			}
			continue
		}
		var addrs []netip.Addr
		for _, ip := range ips {
			if addr, ok := netip.AddrFromSlice(ip.To4()); ok {
				addrs = append(addrs, addr)
			}
		}
		if len(addrs) > 0 {
			return dnsServerResult{addrs: addrs, matchedName: name}
		}
	}
	return dnsServerResult{allNotFound: allNotFound, err: lastErr}
}

// partitionTargets splits pre-validated targets into direct prefixes, single IPs, hostnames, and wildcard domains.
func partitionTargets(targets []string) (prefixes []netip.Prefix, directHosts []string, hostnames []string, wildcards []string) {
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		if sfx, ok := parseWildcardDomain(t); ok {
			wildcards = append(wildcards, sfx)
			continue
		}
		if p, err := netip.ParsePrefix(t); err == nil {
			prefixes = append(prefixes, p.Masked())
			if p.Bits() == 32 {
				directHosts = append(directHosts, p.Addr().String())
			}
			continue
		}
		if addr, err := netip.ParseAddr(t); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(addr, 32))
			directHosts = append(directHosts, addr.String())
			continue
		}
		hostnames = append(hostnames, t)
	}
	return prefixes, directHosts, hostnames, wildcards
}

func buildSearchCandidates(host string, searchDomains []string) []string {
	if strings.Contains(host, ".") || len(searchDomains) == 0 {
		return []string{host}
	}
	out := make([]string, 0, len(searchDomains)+1)
	for _, d := range searchDomains {
		d = strings.Trim(strings.TrimSpace(d), ".")
		if d != "" {
			out = append(out, host+"."+d)
		}
	}
	out = append(out, host)
	return out
}

func dedupePrefixes(in []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{}, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		p = p.Masked()
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	return out
}
