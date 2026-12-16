//go:build windows

package vpn

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestPartitionAndDedupeTargets(t *testing.T) {
	prefixes, directHosts, hostnames, wildcards := partitionTargets([]string{
		"WORKSTATION-01",
		"*.Example.COM",
		".corp.local",
		"10.42.1.5",
		"10.42.0.10/16",
		"10.99.0.1/32",
	})

	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("10.42.1.5/32"),
		netip.MustParsePrefix("10.42.0.0/16"),
		netip.MustParsePrefix("10.99.0.1/32"),
	}
	if !reflect.DeepEqual(prefixes, wantPrefixes) {
		t.Fatalf("prefixes = %v, want %v", prefixes, wantPrefixes)
	}
	if !reflect.DeepEqual(directHosts, []string{"10.42.1.5", "10.99.0.1"}) {
		t.Fatalf("directHosts = %v", directHosts)
	}
	if !reflect.DeepEqual(hostnames, []string{"WORKSTATION-01"}) {
		t.Fatalf("hostnames = %v", hostnames)
	}
	if !reflect.DeepEqual(wildcards, []string{".example.com", ".corp.local"}) {
		t.Fatalf("wildcards = %v", wildcards)
	}

	deduped := dedupePrefixes([]netip.Prefix{
		netip.MustParsePrefix("10.42.0.10/16"),
		netip.MustParsePrefix("10.42.5.1/16"),
		netip.MustParsePrefix("10.42.1.5/32"),
	})
	wantDeduped := []netip.Prefix{
		netip.MustParsePrefix("10.42.0.0/16"),
		netip.MustParsePrefix("10.42.1.5/32"),
	}
	if !reflect.DeepEqual(deduped, wantDeduped) {
		t.Fatalf("dedupePrefixes() = %v, want %v", deduped, wantDeduped)
	}
}

func TestBuildSearchCandidates(t *testing.T) {
	got := buildSearchCandidates("WORKSTATION-01", []string{"corp.local", "ad.example.com"})
	want := []string{"WORKSTATION-01.corp.local", "WORKSTATION-01.ad.example.com", "WORKSTATION-01"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("buildSearchCandidates() = %v, want %v", got, want)
	}

	fqdn := buildSearchCandidates("host.corp.local", []string{"corp.local"})
	if !reflect.DeepEqual(fqdn, []string{"host.corp.local"}) {
		t.Fatalf("FQDN should not append search domains: %v", fqdn)
	}
}

func TestRedactSecrets(t *testing.T) {
	secrets := []string{"DSID=a+b=c", "a%2Bb%3Dc", "a+b=c", ""}
	got := redactSecrets("cookie=DSID=a+b=c url=a%2Bb%3Dc raw=a+b=c", secrets)
	want := "cookie=[REDACTED] url=[REDACTED] raw=[REDACTED]"
	if got != want {
		t.Fatalf("redactSecrets() = %q, want %q", got, want)
	}
}

func TestAnyPrefixCovers(t *testing.T) {
	prefixes := []netip.Prefix{netip.MustParsePrefix("10.42.0.0/16")}
	if !anyPrefixCovers(prefixes, netip.MustParseAddr("10.42.7.1")) {
		t.Fatal("expected 10.42.0.0/16 to cover 10.42.7.1")
	}
	if anyPrefixCovers(prefixes, netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("did not expect 10.42.0.0/16 to cover 192.0.2.1")
	}
}

// TestDNSNXDomainDoesNotStarveValidHost verifies that an NXDOMAIN response stops
// immediately rather than retrying until the deadline and starving sibling lookups.
func TestDNSNXDomainDoesNotStarveValidHost(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer func() { _ = pc.Close() }()

	go serveMockDNS(pc, map[string][4]byte{
		"good.corp.": {10, 42, 1, 9},
	})

	endpoints := []string{pc.LocalAddr().String()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	_, _, allNotFound, err := resolveHostViaAddrs(ctx, "typo.corp", endpoints, nil)
	if err == nil || !allNotFound {
		t.Fatalf("expected authoritative NXDOMAIN, got allNotFound=%v err=%v", allNotFound, err)
	}

	ips, matched, _, err := resolveHostViaAddrs(ctx, "good.corp", endpoints, nil)
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("10.42.1.9") || matched != "good.corp" {
		t.Fatalf("expected (10.42.1.9, good.corp), got (%v, %q, %v)", ips, matched, err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("NXDOMAIN + valid lookup took too long: %v", elapsed)
	}
}

// TestDNSParallelServersSkipsSilentPrimary verifies a silent primary DNS server
// does not stall resolution when a secondary DNS server responds immediately.
func TestDNSParallelServersSkipsSilentPrimary(t *testing.T) {
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent udp: %v", err)
	}
	defer func() { _ = silent.Close() }()

	live, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen live udp: %v", err)
	}
	defer func() { _ = live.Close() }()

	go serveMockDNS(live, map[string][4]byte{
		"fast.corp.": {10, 42, 2, 7},
	})

	endpoints := []string{silent.LocalAddr().String(), live.LocalAddr().String()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	ips, matched, _, err := resolveHostViaAddrs(ctx, "fast.corp", endpoints, nil)
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("10.42.2.7") || matched != "fast.corp" {
		t.Fatalf("expected (10.42.2.7, fast.corp), got (%v, %q, %v)", ips, matched, err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("silent primary stalled secondary DNS lookup: %v", elapsed)
	}
}

func serveMockDNS(pc net.PacketConn, records map[string][4]byte) {
	buf := make([]byte, 512)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil || n < 12 {
			return
		}
		qname, qend := parseDNSQName(buf[:n], 12)
		if qend+4 > n {
			continue
		}
		question := buf[12 : qend+4]

		resp := make([]byte, 0, 64)
		resp = append(resp, buf[0], buf[1]) // txid
		ip, ok := records[strings.ToLower(qname)]
		if ok {
			resp = append(resp, 0x81, 0x80) // standard response, NOERROR
			resp = append(resp, 0, 1, 0, 1, 0, 0, 0, 0)
			resp = append(resp, question...)
			resp = append(resp, 0xc0, 0x0c) // pointer to qname
			resp = append(resp, 0, 1, 0, 1) // type A, class IN
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = append(resp, 0, 4)
			resp = append(resp, ip[:]...)
		} else {
			resp = append(resp, 0x81, 0x83) // standard response, NXDOMAIN
			resp = append(resp, 0, 1, 0, 0, 0, 0, 0, 0)
			resp = append(resp, question...)
		}
		_, _ = pc.WriteTo(resp, addr)
	}
}

func parseDNSQName(pkt []byte, off int) (string, int) {
	var labels []string
	for off < len(pkt) {
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if off+l > len(pkt) {
			return "", len(pkt)
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return strings.Join(labels, ".") + ".", off
}
