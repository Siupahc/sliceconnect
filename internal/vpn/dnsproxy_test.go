//go:build windows

package vpn

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func packQuery(t *testing.T, id uint16, name string, qtype dnsmessage.Type) ([]byte, dnsmessage.Question) {
	t.Helper()
	n, err := dnsmessage.NewName(name)
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	q := dnsmessage.Question{Name: n, Type: qtype, Class: dnsmessage.ClassINET}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{q},
	}
	b, err := msg.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	return b, q
}

func serveMockTCPReply(ln net.Listener, records map[string][4]byte) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer func() { _ = c.Close() }()
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(lenBuf[:]))
			req := make([]byte, n)
			if _, err := io.ReadFull(c, req); err != nil {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(req)
			if err != nil {
				return
			}
			q, err := p.Question()
			if err != nil {
				return
			}
			reply := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 hdr.ID,
					Response:           true,
					RecursionDesired:   hdr.RecursionDesired,
					RecursionAvailable: true,
					RCode:              dnsmessage.RCodeNameError,
				},
				Questions: []dnsmessage.Question{q},
			}
			if ip, ok := records[q.Name.String()]; ok {
				reply.RCode = dnsmessage.RCodeSuccess
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: ip},
				}}
			}
			out, err := reply.Pack()
			if err != nil {
				return
			}
			binary.BigEndian.PutUint16(lenBuf[:], uint16(len(out)))
			_, _ = c.Write(lenBuf[:])
			_, _ = c.Write(out)
		}(conn)
	}
}

func TestSplitDNSProxyWildcardInstallsRouteBeforeReply(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	go serveMockDNS(upstream, map[string][4]byte{
		"app.example.com.": {10, 42, 5, 12},
	})

	var (
		mu     sync.Mutex
		routed []netip.Addr
	)
	proxy, err := startSplitDNSProxy(
		context.Background(),
		[]string{"127.0.0.1:0"},
		[]string{upstream.LocalAddr().String()},
		[]string{".example.com"},
		netip.MustParseAddr("198.51.100.1"),
		func(ip netip.Addr) error {
			mu.Lock()
			routed = append(routed, ip)
			mu.Unlock()
			return nil
		},
		nil,
	)
	if err != nil {
		t.Fatalf("startSplitDNSProxy: %v", err)
	}
	defer proxy.Close()

	proxyAddr := proxy.pc.LocalAddr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Oversized 5000-byte datagram must not kill serveUDP().
	if conn, err := net.Dial("udp4", proxyAddr); err == nil {
		_, _ = conn.Write(make([]byte, 5000))
		_ = conn.Close()
	}

	// First lookup must install the /32 route synchronously before returning the DNS answer.
	qBytes, q := packQuery(t, 0x1234, "app.example.com.", dnsmessage.TypeA)
	resp, err := exchangeUDP(ctx, proxyAddr, qBytes, q)
	if err != nil {
		t.Fatalf("exchangeUDP A: %v", err)
	}
	ips, err := extractAnswerIPv4s(resp)
	if err != nil || !reflect.DeepEqual(ips, []netip.Addr{netip.MustParseAddr("10.42.5.12")}) {
		t.Fatalf("answer IPs = (%v, %v), want [10.42.5.12]", ips, err)
	}

	mu.Lock()
	count1 := len(routed)
	mu.Unlock()
	if count1 != 1 || routed[0] != netip.MustParseAddr("10.42.5.12") {
		t.Fatalf("routed after first lookup = %v, want [10.42.5.12]", routed)
	}

	// Second lookup for same IP must deduplicate route installation.
	q2Bytes, q2 := packQuery(t, 0x1235, "app.example.com.", dnsmessage.TypeA)
	if _, err := exchangeUDP(ctx, proxyAddr, q2Bytes, q2); err != nil {
		t.Fatalf("exchangeUDP A #2: %v", err)
	}
	mu.Lock()
	count2 := len(routed)
	mu.Unlock()
	if count2 != 1 {
		t.Fatalf("expected deduplicated route install, got %d calls", count2)
	}

	// AAAA query returns empty NOERROR without touching routes.
	qAABytes, qAA := packQuery(t, 0x1236, "app.example.com.", dnsmessage.TypeAAAA)
	respAAAA, err := exchangeUDP(ctx, proxyAddr, qAABytes, qAA)
	if err != nil {
		t.Fatalf("exchangeUDP AAAA: %v", err)
	}
	var parser dnsmessage.Parser
	hdr, err := parser.Start(respAAAA)
	if err != nil || hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("AAAA response header = (%+v, %v), want RCodeSuccess", hdr, err)
	}
	_ = parser.SkipAllQuestions()
	if ans, err := parser.AllAnswers(); err != nil || len(ans) != 0 {
		t.Fatalf("AAAA response should have 0 answers, got (%v, %v)", ans, err)
	}

	// Out-of-scope domain must be REFUSED.
	qExtBytes, qExt := packQuery(t, 0x1237, "other.org.", dnsmessage.TypeA)
	respExt, err := exchangeUDP(ctx, proxyAddr, qExtBytes, qExt)
	if err != nil {
		t.Fatalf("exchangeUDP external: %v", err)
	}
	var pExt dnsmessage.Parser
	hdrExt, err := pExt.Start(respExt)
	if err != nil || hdrExt.RCode != dnsmessage.RCodeRefused {
		t.Fatalf("external response RCode = (%v, %v), want RCodeRefused", hdrExt.RCode, err)
	}
}

func TestSplitDNSProxyRouteConcurrencyAndFailure(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	go serveMockDNS(upstream, map[string][4]byte{
		"slow.example.com.": {10, 42, 6, 1},
		"fail.example.com.": {10, 42, 6, 2},
	})

	var routeDone atomic.Bool
	proxy, err := startSplitDNSProxy(
		context.Background(),
		[]string{"127.0.0.1:0"},
		[]string{upstream.LocalAddr().String()},
		[]string{".example.com"},
		netip.MustParseAddr("198.51.100.1"),
		func(ip netip.Addr) error {
			if ip == netip.MustParseAddr("10.42.6.2") {
				return errors.New("route failed")
			}
			time.Sleep(80 * time.Millisecond)
			routeDone.Store(true)
			return nil
		},
		nil,
	)
	if err != nil {
		t.Fatalf("startSplitDNSProxy: %v", err)
	}
	defer proxy.Close()

	proxyAddr := proxy.pc.LocalAddr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Two concurrent queries for slow.example.com must BOTH wait until routeDone is true.
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			qb, q := packQuery(t, id, "slow.example.com.", dnsmessage.TypeA)
			if _, err := exchangeUDP(ctx, proxyAddr, qb, q); err != nil {
				t.Errorf("concurrent query %d: %v", id, err)
				return
			}
			if !routeDone.Load() {
				t.Errorf("query %d returned IP before route installation finished", id)
			}
		}(uint16(0x3000 + i))
	}
	wg.Wait()

	// Route failure must return SERVFAIL instead of leaking an unrouted IP.
	fb, fq := packQuery(t, 0x3010, "fail.example.com.", dnsmessage.TypeA)
	resp, err := exchangeUDP(ctx, proxyAddr, fb, fq)
	if err != nil {
		t.Fatalf("exchangeUDP fail: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil || hdr.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("expected SERVFAIL on route failure, got (%v, %v)", hdr.RCode, err)
	}
}

func TestSplitDNSProxyTCP(t *testing.T) {
	tcpUp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp upstream: %v", err)
	}
	defer func() { _ = tcpUp.Close() }()
	go serveMockTCPReply(tcpUp, map[string][4]byte{
		"srv.example.com.": {10, 42, 7, 7},
	})

	var routed []netip.Addr
	proxy, err := startSplitDNSProxy(
		context.Background(),
		[]string{"127.0.0.1:0"},
		[]string{tcpUp.Addr().String()},
		[]string{".example.com"},
		netip.MustParseAddr("198.51.100.1"),
		func(ip netip.Addr) error {
			routed = append(routed, ip)
			return nil
		},
		nil,
	)
	if err != nil {
		t.Fatalf("startSplitDNSProxy: %v", err)
	}
	defer proxy.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	qb, q := packQuery(t, 0x4001, "srv.example.com.", dnsmessage.TypeA)
	resp, err := exchangeTCP(ctx, proxy.ln.Addr().String(), qb, q)
	if err != nil {
		t.Fatalf("exchangeTCP: %v", err)
	}
	ips, err := extractAnswerIPv4s(resp)
	if err != nil || !reflect.DeepEqual(ips, []netip.Addr{netip.MustParseAddr("10.42.7.7")}) {
		t.Fatalf("TCP answer IPs = (%v, %v), want [10.42.7.7]", ips, err)
	}
	if !reflect.DeepEqual(routed, []netip.Addr{netip.MustParseAddr("10.42.7.7")}) {
		t.Fatalf("TCP routed = %v, want [10.42.7.7]", routed)
	}
}

func TestSplitDNSProxyUpstreamPriorityAndGrace(t *testing.T) {
	// Server 1 always replies REFUSED; server 2 replies NXDOMAIN; server 3 is silent.
	refuser, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen refuser: %v", err)
	}
	defer func() { _ = refuser.Close() }()
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := refuser.ReadFrom(buf)
			if err != nil || n < 12 {
				return
			}
			var p dnsmessage.Parser
			hdr, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			if r, err := buildSimpleDNSReply(hdr, q, dnsmessage.RCodeRefused); err == nil {
				_, _ = refuser.WriteTo(r, addr)
			}
		}
	}()

	nxServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen nxServer: %v", err)
	}
	defer func() { _ = nxServer.Close() }()
	go serveMockDNS(nxServer, map[string][4]byte{})

	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen silent: %v", err)
	}
	defer func() { _ = silent.Close() }()

	qb, q := packQuery(t, 0x5001, "missing.example.com.", dnsmessage.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	start := time.Now()
	resp, err := forwardDNSQuery(ctx, qb, q, []string{
		refuser.LocalAddr().String(),
		nxServer.LocalAddr().String(),
		silent.LocalAddr().String(),
	}, false)
	if err != nil {
		t.Fatalf("forwardDNSQuery: %v", err)
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil || hdr.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("expected NXDOMAIN over REFUSED, got (%v, %v)", hdr.RCode, err)
	}
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("NXDOMAIN with silent upstream took too long: %v", elapsed)
	}
}

func TestSplitDNSProxySkipsGatewayAndNonRoutable(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upstream.Close() }()

	gw := netip.MustParseAddr("198.51.100.1")
	go serveMockDNS(upstream, map[string][4]byte{
		"gw.example.com.":   {198, 51, 100, 1},
		"loop.example.com.": {127, 0, 0, 1},
	})

	called := 0
	proxy, err := startSplitDNSProxy(
		context.Background(),
		[]string{"127.0.0.1:0"},
		[]string{upstream.LocalAddr().String()},
		[]string{".example.com"},
		gw,
		func(_ netip.Addr) error {
			called++
			return nil
		},
		nil,
	)
	if err != nil {
		t.Fatalf("startSplitDNSProxy: %v", err)
	}
	defer proxy.Close()

	proxyAddr := proxy.pc.LocalAddr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	for i, name := range []string{"gw.example.com.", "loop.example.com."} {
		qb, q := packQuery(t, uint16(0x2000+i), name, dnsmessage.TypeA)
		if _, err := exchangeUDP(ctx, proxyAddr, qb, q); err != nil {
			t.Fatalf("exchangeUDP %s: %v", name, err)
		}
	}
	if called != 0 {
		t.Fatalf("expected 0 route installs for gateway/loopback IPs, got %d", called)
	}
}

func TestExpandAndChunkNRPT(t *testing.T) {
	got := expandNRPTNamespaces([]string{" .Example.COM. ", ".example.com", "APP.corp.local", "BAREHOST", ".com", "", "."})
	want := []string{".example.com", "example.com", "app.corp.local"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expandNRPTNamespaces() = %v, want %v", got, want)
	}

	chunks := chunkStrings([]string{"a", "b", "c", "d", "e"}, 2)
	wantChunks := [][]string{{"a", "b"}, {"c", "d"}, {"e"}}
	if !reflect.DeepEqual(chunks, wantChunks) {
		t.Fatalf("chunkStrings() = %v, want %v", chunks, wantChunks)
	}
}
