//go:build windows

package vpn

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

var defaultProxyListenAddrs = []string{
	"127.0.10.53:53",
	"127.0.10.54:53",
	"127.0.10.55:53",
}

const (
	dnsProxyMaxInFlight = 32
	dnsProxyTimeout     = 2500 * time.Millisecond
	dnsFallbackGrace    = 250 * time.Millisecond
	dnsMaxPacketSize    = 65535
)

// splitDNSProxy listens on a dedicated loopback IP (UDP and TCP), forwards allowed NRPT domain
// queries to the VPN's internal DNS servers, and installs /32 Wintun routes for returned IPv4s
// before sending each reply back to Windows.
type splitDNSProxy struct {
	pc        net.PacketConn
	ln        net.Listener
	listenIP  string
	upstreams []string
	exact     map[string]struct{}
	suffixes  []string
	gwAddr    netip.Addr
	onRoute   func(netip.Addr) error
	logFn     func(string)

	mu        sync.Mutex
	installed map[netip.Addr]struct{}

	sem       chan struct{}
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	done      chan struct{}
}

func startSplitDNSProxy(
	parentCtx context.Context,
	listenAddrs []string,
	upstreams []string,
	namespaces []string,
	gwAddr netip.Addr,
	onRoute func(netip.Addr) error,
	logFn func(string),
) (*splitDNSProxy, error) {
	if len(upstreams) == 0 {
		return nil, errors.New("no upstream DNS server for split-DNS proxy")
	}
	if len(listenAddrs) == 0 {
		listenAddrs = defaultProxyListenAddrs
	}

	var (
		pc      net.PacketConn
		ln      net.Listener
		lastErr error
	)
	for _, addr := range listenAddrs {
		pConn, err := net.ListenPacket("udp4", addr)
		if err != nil {
			lastErr = err
			continue
		}
		tLn, err := net.Listen("tcp4", pConn.LocalAddr().String())
		if err != nil {
			_ = pConn.Close()
			lastErr = err
			continue
		}
		pc = pConn
		ln = tLn
		break
	}
	if pc == nil {
		return nil, fmt.Errorf("bind local split-DNS proxy: %w", lastErr)
	}

	host, _, err := net.SplitHostPort(pc.LocalAddr().String())
	if err != nil {
		_ = pc.Close()
		_ = ln.Close()
		return nil, err
	}

	exact := make(map[string]struct{})
	var suffixes []string
	for _, ns := range expandNRPTNamespaces(namespaces) {
		if strings.HasPrefix(ns, ".") {
			suffixes = append(suffixes, ns)
		} else {
			exact[ns] = struct{}{}
		}
	}

	ctx, cancel := context.WithCancel(parentCtx)
	p := &splitDNSProxy{
		pc:        pc,
		ln:        ln,
		listenIP:  host,
		upstreams: upstreams,
		exact:     exact,
		suffixes:  suffixes,
		gwAddr:    gwAddr,
		onRoute:   onRoute,
		logFn:     logFn,
		installed: make(map[netip.Addr]struct{}),
		sem:       make(chan struct{}, dnsProxyMaxInFlight),
		ctx:       ctx,
		cancel:    cancel,
		done:      make(chan struct{}),
	}

	var serveWG sync.WaitGroup
	serveWG.Add(2)
	go func() {
		defer serveWG.Done()
		p.serveUDP()
	}()
	go func() {
		defer serveWG.Done()
		p.serveTCP()
	}()
	go func() {
		serveWG.Wait()
		close(p.done)
	}()

	return p, nil
}

func (p *splitDNSProxy) ListenIP() string {
	return p.listenIP
}

func (p *splitDNSProxy) Close() {
	p.closeOnce.Do(func() {
		p.cancel()
		_ = p.pc.Close()
		_ = p.ln.Close()
		<-p.done
	})
}

func (p *splitDNSProxy) serveUDP() {
	var wg sync.WaitGroup
	defer wg.Wait()

	buf := make([]byte, dnsMaxPacketSize)
	for {
		n, addr, err := p.pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || p.ctx.Err() != nil {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)

		select {
		case p.sem <- struct{}{}:
		case <-p.ctx.Done():
			return
		}

		wg.Add(1)
		go func(query []byte, client net.Addr) {
			defer wg.Done()
			defer func() { <-p.sem }()
			if resp := p.processQuery(query, false); resp != nil {
				_, _ = p.pc.WriteTo(resp, client)
			}
		}(pkt, addr)
	}
}

func (p *splitDNSProxy) serveTCP() {
	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := p.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || p.ctx.Err() != nil {
				return
			}
			continue
		}

		select {
		case p.sem <- struct{}{}:
		case <-p.ctx.Done():
			_ = conn.Close()
			return
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-p.sem }()
			p.handleTCPConn(c)
		}(conn)
	}
}

func (p *splitDNSProxy) handleTCPConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(p.ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		return
	}
	query := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}

	resp := p.processQuery(query, true)
	if len(resp) == 0 || len(resp) > dnsMaxPacketSize {
		return
	}
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(resp)))
	_, _ = conn.Write(lenBuf[:])
	_, _ = conn.Write(resp)
}

func (p *splitDNSProxy) allows(qname string) bool {
	if _, ok := p.exact[qname]; ok {
		return true
	}
	for _, sfx := range p.suffixes {
		bare := strings.TrimPrefix(sfx, ".")
		if qname == bare || strings.HasSuffix(qname, sfx) {
			return true
		}
	}
	return false
}

func (p *splitDNSProxy) processQuery(query []byte, useTCP bool) []byte {
	var parser dnsmessage.Parser
	hdr, err := parser.Start(query)
	if err != nil || hdr.Response {
		return nil
	}
	q, err := parser.Question()
	if err != nil {
		return nil
	}

	qname := strings.ToLower(strings.TrimSuffix(q.Name.String(), "."))
	if !p.allows(qname) {
		resp, _ := buildSimpleDNSReply(hdr, q, dnsmessage.RCodeRefused)
		return resp
	}

	// Suppress AAAA answers on this IPv4-only tunnel so clients connect over the routed IPv4.
	if q.Type == dnsmessage.TypeAAAA {
		resp, _ := buildSimpleDNSReply(hdr, q, dnsmessage.RCodeSuccess)
		return resp
	}

	qCtx, cancel := context.WithTimeout(p.ctx, dnsProxyTimeout)
	resp, err := forwardDNSQuery(qCtx, query, q, p.upstreams, useTCP)
	cancel()
	if err != nil {
		failResp, _ := buildSimpleDNSReply(hdr, q, dnsmessage.RCodeServerFailure)
		return failResp
	}

	ips, err := extractAnswerIPv4s(resp)
	if err != nil {
		failResp, _ := buildSimpleDNSReply(hdr, q, dnsmessage.RCodeServerFailure)
		return failResp
	}
	for _, ip := range ips {
		if err := p.ensureRoute(ip, qname); err != nil {
			failResp, _ := buildSimpleDNSReply(hdr, q, dnsmessage.RCodeServerFailure)
			return failResp
		}
	}

	return resp
}

// ensureRoute installs a /32 route while holding p.mu so concurrent queries for the same IP
// cannot return the address to Windows before the route actually exists.
func (p *splitDNSProxy) ensureRoute(ip netip.Addr, qname string) error {
	if !ip.Is4() || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
		return nil
	}
	if p.gwAddr.IsValid() && ip == p.gwAddr {
		return nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if _, seen := p.installed[ip]; seen {
		return nil
	}
	if p.onRoute != nil {
		if err := p.onRoute(ip); err != nil {
			if p.logFn != nil {
				p.logFn(fmt.Sprintf("warning: dynamic route %s/32 for %s failed: %v", ip, qname, err))
			}
			return err
		}
	}
	p.installed[ip] = struct{}{}
	if p.logFn != nil {
		p.logFn(fmt.Sprintf("dynamic route added %s/32 (%s)", ip, qname))
	}
	return nil
}

type dnsReplyPriority int

const (
	priorityError dnsReplyPriority = iota + 1
	priorityAuthoritative
	priorityPositive
)

type dnsForwardResult struct {
	resp     []byte
	priority dnsReplyPriority
	err      error
}

func forwardDNSQuery(ctx context.Context, query []byte, wantQ dnsmessage.Question, upstreams []string, useTCP bool) ([]byte, error) {
	subCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan dnsForwardResult, len(upstreams))
	for _, server := range upstreams {
		go func(addr string) {
			var (
				resp []byte
				err  error
			)
			if useTCP {
				resp, err = exchangeTCP(subCtx, addr, query, wantQ)
			} else {
				resp, err = exchangeUDP(subCtx, addr, query, wantQ)
			}
			if err != nil {
				ch <- dnsForwardResult{err: err}
				return
			}
			ch <- dnsForwardResult{resp: resp, priority: classifyDNSReply(resp)}
		}(server)
	}

	var (
		bestResp []byte
		bestPrio dnsReplyPriority
		lastErr  error
		grace    <-chan time.Time
		timer    *time.Timer
	)
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for range upstreams {
		select {
		case res := <-ch:
			if res.err != nil {
				lastErr = res.err
				continue
			}
			if res.priority == priorityPositive {
				return res.resp, nil
			}
			if res.priority > bestPrio {
				bestResp = res.resp
				bestPrio = res.priority
				if bestPrio == priorityAuthoritative && timer == nil {
					timer = time.NewTimer(dnsFallbackGrace)
					grace = timer.C
				}
			}
		case <-grace:
			return bestResp, nil
		}
	}
	if bestResp != nil {
		return bestResp, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("upstream DNS query failed")
}

func exchangeUDP(ctx context.Context, serverAddr string, query []byte, wantQ dnsmessage.Question) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp4", serverAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	if _, err := conn.Write(query); err != nil {
		return nil, err
	}

	buf := make([]byte, dnsMaxPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp := buf[:n]
	if err := validateDNSReply(query, wantQ, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func exchangeTCP(ctx context.Context, serverAddr string, query []byte, wantQ dnsmessage.Question) ([]byte, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp4", serverAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stop()

	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 {
		return nil, errors.New("empty TCP DNS reply")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if err := validateDNSReply(query, wantQ, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func validateDNSReply(query []byte, wantQ dnsmessage.Question, resp []byte) error {
	if len(resp) < 12 || resp[0] != query[0] || resp[1] != query[1] {
		return errors.New("mismatched DNS transaction ID")
	}
	var p dnsmessage.Parser
	hdr, err := p.Start(resp)
	if err != nil || !hdr.Response {
		return errors.New("invalid DNS reply header")
	}
	q, err := p.Question()
	if err != nil {
		return errors.New("missing DNS reply question")
	}
	if q.Type != wantQ.Type || q.Class != wantQ.Class || !strings.EqualFold(q.Name.String(), wantQ.Name.String()) {
		return errors.New("mismatched DNS reply question")
	}
	return nil
}

func classifyDNSReply(pkt []byte) dnsReplyPriority {
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil {
		return priorityError
	}
	switch hdr.RCode {
	case dnsmessage.RCodeSuccess:
		if err := p.SkipAllQuestions(); err != nil {
			return priorityError
		}
		if ans, err := p.AllAnswers(); err == nil && len(ans) > 0 {
			return priorityPositive
		}
		return priorityAuthoritative
	case dnsmessage.RCodeNameError:
		return priorityAuthoritative
	default:
		return priorityError
	}
}

func extractAnswerIPv4s(pkt []byte) ([]netip.Addr, error) {
	var p dnsmessage.Parser
	if _, err := p.Start(pkt); err != nil {
		return nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	answers, err := p.AllAnswers()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ans := range answers {
		if a, ok := ans.Body.(*dnsmessage.AResource); ok {
			out = append(out, netip.AddrFrom4(a.A))
		}
	}
	return out, nil
}

func buildSimpleDNSReply(reqHdr dnsmessage.Header, q dnsmessage.Question, rcode dnsmessage.RCode) ([]byte, error) {
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 reqHdr.ID,
			Response:           true,
			RecursionDesired:   reqHdr.RecursionDesired,
			RecursionAvailable: true,
			RCode:              rcode,
		},
		Questions: []dnsmessage.Question{q},
	}
	return msg.Pack()
}
