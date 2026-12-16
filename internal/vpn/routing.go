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

// configureWintunInterface configures IPv4 /32, MTU, and disables DAD via WinIPCfg
// so Wintun is immediately Preferred and routable without installing 0.0.0.0/0.
func configureWintunInterface(ifIdx int, vpnAddr netip.Addr, mtu int) error {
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
	return luid.SetIPAddressesForFamily(windows.AF_INET, []netip.Prefix{netip.PrefixFrom(vpnAddr, 32)})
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

// installHostnameRoutes temporarily routes VPN DNS servers through Wintun, resolves all
// hostnames in parallel within a 10s deadline, installs their /32 routes, and cleans up temp DNS routes.
func installHostnameRoutes(
	ctx context.Context,
	ifIdx int,
	gwAddr netip.Addr,
	directPrefixes []netip.Prefix,
	directHosts []string,
	hostnames []string,
	dnsServers []netip.Addr,
	searchDomains []string,
	logFn func(string),
) (map[string]string, []hostEntry, int, error) {
	resolved := make(map[string]string, len(directHosts)+len(hostnames))
	for _, h := range directHosts {
		resolved[h] = h
	}
	if len(hostnames) == 0 {
		return resolved, nil, 0, nil
	}
	if len(dnsServers) == 0 {
		if len(directPrefixes) > 0 {
			logFn("warning: VPN provided no internal DNS server; skipping hostname targets")
			return resolved, nil, 0, nil
		}
		return nil, nil, 0, errors.New("no internal DNS server provided by VPN to resolve hostnames")
	}

	logFn(fmt.Sprintf("Resolving %v via VPN DNS %v...", hostnames, dnsServers))

	var tempDNSRoutes []netip.Prefix
	for _, dnsIP := range dnsServers {
		if gwAddr.IsValid() && dnsIP == gwAddr {
			continue
		}
		p := netip.PrefixFrom(dnsIP, 32)
		if err := addRoute(ifIdx, p); err != nil {
			logFn(fmt.Sprintf("warning: temporary DNS route %s failed: %v", p.String(), err))
		} else {
			tempDNSRoutes = append(tempDNSRoutes, p)
		}
	}

	keep := make(map[netip.Prefix]struct{}, len(directPrefixes)+len(hostnames))
	for _, p := range directPrefixes {
		keep[p] = struct{}{}
	}
	defer func() {
		for _, p := range tempDNSRoutes {
			if _, ok := keep[p]; !ok {
				_ = deleteRoute(ifIdx, p)
			}
		}
	}()

	dnsCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	results := resolveAllHosts(dnsCtx, hostnames, dnsServers, searchDomains)

	var hostEntries []hostEntry
	installed := 0
	for _, res := range results {
		if res.err != nil {
			logFn(fmt.Sprintf("warning: DNS lookup failed for %s (%v)", res.host, res.err))
			continue
		}

		var firstInstalled string
		for _, ip := range res.ips {
			if gwAddr.IsValid() && ip == gwAddr {
				logFn(fmt.Sprintf("warning: skipping %s (%s) because it matches the VPN gateway", res.host, ip))
				continue
			}
			p := netip.PrefixFrom(ip, 32)
			if err := addRoute(ifIdx, p); err != nil {
				logFn(fmt.Sprintf("warning: failed to add route %s (%v)", p.String(), err))
				continue
			}
			keep[p] = struct{}{}
			installed++
			if firstInstalled == "" {
				firstInstalled = ip.String()
			}
			logFn(fmt.Sprintf("route added %s (if=%d)", p.String(), ifIdx))
		}
		if firstInstalled != "" {
			resolved[res.host] = firstInstalled
			names := []string{res.host}
			if res.matchedName != "" && !strings.EqualFold(res.matchedName, res.host) {
				names = append(names, res.matchedName)
			}
			hostEntries = append(hostEntries, hostEntry{IP: firstInstalled, Names: names})
			logFn(fmt.Sprintf("resolved %s -> %s", res.host, firstInstalled))
		}
	}
	return resolved, hostEntries, installed, nil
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

// partitionTargets splits pre-validated targets into direct prefixes, single IPs, and hostnames.
func partitionTargets(targets []string) (prefixes []netip.Prefix, directHosts []string, hostnames []string) {
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if t == "" {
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
	return prefixes, directHosts, hostnames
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
