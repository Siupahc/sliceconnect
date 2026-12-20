//go:build windows

package vpn

/*
#cgo LDFLAGS: -lws2_32
#include <winsock2.h>
#include <windows.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

struct openconnect_info;

struct oc_ip_info {
	const char *addr;
	const char *netmask;
	const char *addr6;
	const char *netmask6;
	const char *dns[3];
	const char *nbns[3];
	const char *domain;
	const char *proxy_pac;
	int mtu;
	void *split_dns;
	void *split_includes;
	void *split_excludes;
	char *gateway_addr;
};

typedef int (*oc_validate_cert_vfn)(void *privdata, const char *reason);
typedef int (*oc_write_config_vfn)(void *privdata, const char *buf, int buflen);
typedef int (*oc_process_auth_vfn)(void *privdata, void *form);
typedef void (*oc_progress_vfn)(void *privdata, int level, const char *fmt, ...);

typedef int (*fn_init_ssl)(void);
typedef struct openconnect_info *(*fn_vpninfo_new)(const char *, oc_validate_cert_vfn, oc_write_config_vfn, oc_process_auth_vfn, oc_progress_vfn, void *);
typedef void (*fn_vpninfo_free)(struct openconnect_info *);
typedef void (*fn_set_loglevel)(struct openconnect_info *, int);
typedef int (*fn_set_protocol)(struct openconnect_info *, const char *);
typedef int (*fn_parse_url)(struct openconnect_info *, const char *);
typedef int (*fn_set_cookie)(struct openconnect_info *, const char *);
typedef int (*fn_disable_dtls)(struct openconnect_info *);
typedef int (*fn_setup_dtls)(struct openconnect_info *, int);
typedef SOCKET (*fn_setup_cmd_pipe)(struct openconnect_info *);
typedef int (*fn_make_cstp)(struct openconnect_info *);
typedef int (*fn_setup_tun)(struct openconnect_info *, const char *, const char *);
typedef int (*fn_get_ip_info)(struct openconnect_info *, const struct oc_ip_info **, const void **, const void **);
typedef const char *(*fn_get_ifname)(struct openconnect_info *);
typedef int (*fn_mainloop)(struct openconnect_info *, int, int);

static HMODULE wintun_dll = NULL;
static HMODULE oc_dll = NULL;
static fn_init_ssl p_init_ssl;
static fn_vpninfo_new p_vpninfo_new;
static fn_vpninfo_free p_vpninfo_free;
static fn_set_loglevel p_set_loglevel;
static fn_set_protocol p_set_protocol;
static fn_parse_url p_parse_url;
static fn_set_cookie p_set_cookie;
static fn_disable_dtls p_disable_dtls;
static fn_setup_dtls p_setup_dtls;
static fn_setup_cmd_pipe p_setup_cmd_pipe;
static fn_make_cstp p_make_cstp;
static fn_setup_tun p_setup_tun;
static fn_get_ip_info p_get_ip_info;
static fn_get_ifname p_get_ifname;
static fn_mainloop p_mainloop;

extern void goOCLog(uintptr_t handle, int level, char *msg);

static void oc_progress_cb(void *privdata, int level, const char *fmt, ...) {
	char buf[2048];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	goOCLog((uintptr_t)privdata, level, buf);
}

static int oc_validate_cert_cb(void *privdata, const char *reason) {
	char buf[512];
	snprintf(buf, sizeof(buf), "TLS certificate rejected: %s", reason ? reason : "untrusted");
	goOCLog((uintptr_t)privdata, 0, buf);
	return -1;
}

enum {
	OC_LOAD_OK          = 0,
	OC_LOAD_WINTUN      = 1,
	OC_LOAD_OPENCONNECT = 2,
	OC_LOAD_SYMBOL      = 3,
	OC_LOAD_SSL         = 4
};

static int oc_load(const wchar_t *wintunPath, const wchar_t *dllPath, DWORD *winErr) {
	if (winErr) {
		*winErr = 0;
	}
	if (oc_dll != NULL) {
		return OC_LOAD_OK;
	}
	// Preload wintun.dll by full path: libopenconnect loads "wintun.dll" with
	// LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32, which
	// ignores bin/ when sliceconnect.exe lives one directory up.
	if (wintun_dll == NULL) {
		wintun_dll = LoadLibraryW(wintunPath);
		if (wintun_dll == NULL) {
			if (winErr) {
				*winErr = GetLastError();
			}
			return OC_LOAD_WINTUN;
		}
	}

	oc_dll = LoadLibraryExW(dllPath, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
	if (oc_dll == NULL) {
		if (winErr) {
			*winErr = GetLastError();
		}
		return OC_LOAD_OPENCONNECT;
	}

#define RESOLVE(field, name) \
	field = (typeof(field))GetProcAddress(oc_dll, name); \
	if (!field) { FreeLibrary(oc_dll); oc_dll = NULL; return OC_LOAD_SYMBOL; }

	RESOLVE(p_init_ssl, "openconnect_init_ssl");
	RESOLVE(p_vpninfo_new, "openconnect_vpninfo_new");
	RESOLVE(p_vpninfo_free, "openconnect_vpninfo_free");
	RESOLVE(p_set_loglevel, "openconnect_set_loglevel");
	RESOLVE(p_set_protocol, "openconnect_set_protocol");
	RESOLVE(p_parse_url, "openconnect_parse_url");
	RESOLVE(p_set_cookie, "openconnect_set_cookie");
	RESOLVE(p_disable_dtls, "openconnect_disable_dtls");
	RESOLVE(p_setup_dtls, "openconnect_setup_dtls");
	RESOLVE(p_setup_cmd_pipe, "openconnect_setup_cmd_pipe");
	RESOLVE(p_make_cstp, "openconnect_make_cstp_connection");
	RESOLVE(p_setup_tun, "openconnect_setup_tun_device");
	RESOLVE(p_get_ip_info, "openconnect_get_ip_info");
	RESOLVE(p_get_ifname, "openconnect_get_ifname");
	RESOLVE(p_mainloop, "openconnect_mainloop");
#undef RESOLVE

	if (p_init_ssl() != 0) {
		FreeLibrary(oc_dll);
		oc_dll = NULL;
		return OC_LOAD_SSL;
	}
	return OC_LOAD_OK;
}

static struct openconnect_info *oc_new(uintptr_t handle) {
	return p_vpninfo_new("OpenConnect", oc_validate_cert_cb, NULL, NULL, oc_progress_cb, (void *)handle);
}
static void oc_free(struct openconnect_info *v) { p_vpninfo_free(v); }
static void oc_set_loglevel(struct openconnect_info *v, int lvl) { p_set_loglevel(v, lvl); }
static int oc_set_protocol(struct openconnect_info *v, const char *p) { return p_set_protocol(v, p); }
static int oc_parse_url(struct openconnect_info *v, const char *u) { return p_parse_url(v, u); }
static int oc_set_cookie(struct openconnect_info *v, const char *c) { return p_set_cookie(v, c); }
static int oc_disable_dtls(struct openconnect_info *v) { return p_disable_dtls(v); }
static int oc_setup_dtls(struct openconnect_info *v, int attempt_period) { return p_setup_dtls(v, attempt_period); }
static SOCKET oc_setup_cmd_pipe(struct openconnect_info *v) { return p_setup_cmd_pipe(v); }
static int oc_make_cstp(struct openconnect_info *v) { return p_make_cstp(v); }
static int oc_setup_tun(struct openconnect_info *v, const char *ifname) { return p_setup_tun(v, NULL, ifname); }
static const struct oc_ip_info *oc_ip_info(struct openconnect_info *v) {
	const struct oc_ip_info *info = NULL;
	if (p_get_ip_info(v, &info, NULL, NULL) != 0) {
		return NULL;
	}
	return info;
}
static const char *oc_ifname(struct openconnect_info *v) { return p_get_ifname(v); }
static int oc_mainloop(struct openconnect_info *v) { return p_mainloop(v, 300, 10); }

static void oc_cancel(SOCKET s) {
	if (s != INVALID_SOCKET) {
		char cmd = 'x'; // OC_CMD_CANCEL
		send(s, &cmd, 1, 0);
	}
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime/cgo"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// EventType identifies lifecycle notifications emitted by a tunnel session.
type EventType string

const (
	EventLog          EventType = "log"
	EventConnected    EventType = "connected"
	EventError        EventType = "error"
	EventDisconnected EventType = "disconnected"
)

const adapterName = "SliceConnect"

// StartRequest describes a split-tunnel VPN connection to establish.
type StartRequest struct {
	ServerURL string
	Protocol  string
	Cookie    string
	Targets   []string
	// TLSOnly disables the UDP data channel (ESP/DTLS). By default libopenconnect tries
	// UDP and falls back to TLS on its own when UDP is blocked.
	TLSOnly bool
}

// TunnelEvent is emitted as the VPN connection progresses.
type TunnelEvent struct {
	Type     EventType
	Message  string
	VPNIP    string
	Resolved map[string]string
}

type cmdPipe struct {
	mu     sync.Mutex
	sock   C.SOCKET
	closed bool
}

func (p *cmdPipe) cancel() {
	p.mu.Lock()
	if !p.closed && p.sock != C.INVALID_SOCKET {
		C.oc_cancel(p.sock)
	}
	p.mu.Unlock()
}

func (p *cmdPipe) markClosed() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
}

// Session represents an active in-process libopenconnect VPN tunnel.
type Session struct {
	cmd      *cmdPipe
	cancel   context.CancelFunc
	done     chan struct{}
	stopOnce sync.Once
}

var (
	loadMu        sync.Mutex
	dllLoaded     bool
	nextSessionID atomic.Uint64
)

//export goOCLog
func goOCLog(handle C.uintptr_t, level C.int, msg *C.char) {
	if level > 1 { // PRG_ERR=0, PRG_INFO=1
		return
	}
	h := cgo.Handle(handle)
	fn, ok := h.Value().(func(string))
	if !ok {
		return
	}
	line := strings.TrimRight(C.GoString(msg), "\r\n")
	if line != "" {
		fn(line)
	}
}

func ensureOpenConnectLoaded() error {
	loadMu.Lock()
	defer loadMu.Unlock()
	if dllLoaded {
		return nil
	}

	selfExe, err := os.Executable()
	if err != nil {
		return err
	}
	dllPath, err := findRuntimeDLL(selfExe, "libopenconnect-5.dll")
	if err != nil {
		return err
	}
	wintunPath, err := findRuntimeDLL(selfExe, "wintun.dll")
	if err != nil {
		return err
	}

	wintunUTF16, err := windows.UTF16PtrFromString(wintunPath)
	if err != nil {
		return err
	}
	dllUTF16, err := windows.UTF16PtrFromString(dllPath)
	if err != nil {
		return err
	}
	var winErr C.DWORD
	rc := C.oc_load((*C.wchar_t)(unsafe.Pointer(wintunUTF16)), (*C.wchar_t)(unsafe.Pointer(dllUTF16)), &winErr)
	switch rc {
	case C.OC_LOAD_OK:
	case C.OC_LOAD_WINTUN:
		return fmt.Errorf("failed to load %s (win32 error %d)", wintunPath, uint32(winErr))
	case C.OC_LOAD_OPENCONNECT:
		return fmt.Errorf("failed to load %s (win32 error %d)", dllPath, uint32(winErr))
	case C.OC_LOAD_SYMBOL:
		return fmt.Errorf("failed to resolve required symbols in %s", dllPath)
	case C.OC_LOAD_SSL:
		return fmt.Errorf("openconnect_init_ssl failed in %s", dllPath)
	default:
		return fmt.Errorf("failed to load %s (code %d)", dllPath, int(rc))
	}
	dllLoaded = true
	return nil
}

func findRuntimeDLL(selfExe, name string) (string, error) {
	exeDir := filepath.Dir(selfExe)
	for _, p := range []string{
		filepath.Join(exeDir, "bin", name),
		filepath.Join(exeDir, name),
	} {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s not found: place OpenConnect DLLs and wintun.dll in %s", name, filepath.Join(exeDir, "bin"))
}

// StartTunnel connects via libopenconnect-5.dll, configures Wintun via winipcfg,
// installs selective split-tunnel routes, and streams status events to onEvent.
func StartTunnel(ctx context.Context, req StartRequest, onEvent func(TunnelEvent)) (*Session, error) {
	if err := ValidateCookie(req.Cookie); err != nil {
		return nil, err
	}
	proto, err := ValidateConnection(req.ServerURL, req.Protocol, req.Targets)
	if err != nil {
		return nil, err
	}
	if err := ensureOpenConnectLoaded(); err != nil {
		return nil, err
	}

	formattedCookie := proto.FormatCookie(req.Cookie)
	secrets := []string{formattedCookie, url.QueryEscape(req.Cookie), req.Cookie}
	logFn := func(line string) {
		onEvent(TunnelEvent{Type: EventLog, Message: redactSecrets(line, secrets)})
	}

	logHandle := cgo.NewHandle(logFn)
	vpninfo := C.oc_new(C.uintptr_t(logHandle))
	if vpninfo == nil {
		logHandle.Delete()
		return nil, errors.New("openconnect_vpninfo_new failed")
	}

	cmd := &cmdPipe{sock: C.INVALID_SOCKET}
	tunOpened := false
	var gwCleanup func()

	teardown := func() {
		if gwCleanup != nil {
			gwCleanup()
			gwCleanup = nil
		}
		// openconnect_vpninfo_free does not close Wintun on its own; exiting mainloop does.
		if tunOpened {
			cmd.cancel()
			_ = C.oc_mainloop(vpninfo)
			tunOpened = false
		}
		cmd.markClosed()
		C.oc_free(vpninfo)
		logHandle.Delete()
	}

	if err := configureOpenConnect(vpninfo, proto, req.ServerURL, formattedCookie, req.TLSOnly); err != nil {
		teardown()
		return nil, err
	}

	cmd.sock = C.oc_setup_cmd_pipe(vpninfo)
	if cmd.sock == C.INVALID_SOCKET {
		teardown()
		return nil, errors.New("openconnect_setup_cmd_pipe failed")
	}

	// Allow ctx cancellation to interrupt CSTP connection setup.
	stopWatch := context.AfterFunc(ctx, cmd.cancel)

	transport := "UDP (ESP/DTLS) with TLS fallback"
	if req.TLSOnly {
		transport = "TLS only"
	}
	logFn("Connecting via libopenconnect (" + proto.ID + ", " + transport + ")...")
	if rc := C.oc_make_cstp(vpninfo); rc != 0 {
		stopWatch()
		teardown()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("TLS tunnel handshake failed (code %d)", int(rc))
	}

	rc := callCString(adapterName, func(cs *C.char) C.int { return C.oc_setup_tun(vpninfo, cs) })
	stopWatch()
	if rc != 0 {
		teardown()
		return nil, fmt.Errorf("wintun adapter setup failed (code %d)", int(rc))
	}
	tunOpened = true

	cfg, err := readTunnelConfig(vpninfo)
	if err != nil {
		teardown()
		return nil, err
	}
	if err := configureWintunInterface(cfg.ifIdx, cfg.vpnAddr, cfg.mtu, cfg.searchDomains); err != nil {
		teardown()
		return nil, fmt.Errorf("configure wintun interface: %w", err)
	}

	directPrefixes, directHosts, hostnames, wildcards := partitionTargets(req.Targets)
	directPrefixes = dedupePrefixes(directPrefixes)

	// Protect the public VPN gateway with a /32 physical route if any target prefix covers it.
	if cfg.gwAddr.IsValid() && anyPrefixCovers(directPrefixes, cfg.gwAddr) {
		cleanup, err := protectGatewayRoute(cfg.ifIdx, cfg.gwAddr)
		if err != nil {
			teardown()
			return nil, fmt.Errorf("target route covers VPN gateway %s and bypass route failed: %w", cfg.gwAddr, err)
		}
		gwCleanup = cleanup
		logFn(fmt.Sprintf("protected VPN gateway %s via physical interface", cfg.gwAddr))
	}

	for _, p := range directPrefixes {
		if err := addRoute(cfg.ifIdx, p); err != nil {
			teardown()
			return nil, fmt.Errorf("add route %s: %w", p.String(), err)
		}
		logFn(fmt.Sprintf("route added %s (if=%d)", p.String(), cfg.ifIdx))
	}

	// Start the UDP data channel (ESP for nc/pulse, DTLS otherwise) once the gateway bypass
	// route exists, mirroring the openconnect CLI. Without this call libopenconnect never
	// opens the UDP socket and everything stays on TLS. On failure, disable UDP so
	// reconnects do not loop on a channel the server does not offer.
	if !req.TLSOnly {
		if rc := C.oc_setup_dtls(vpninfo, 60); rc != 0 {
			C.oc_disable_dtls(vpninfo)
			logFn(fmt.Sprintf("UDP (ESP/DTLS) setup failed (code %d); using TLS only", int(rc)))
		}
	}

	sessionID := fmt.Sprintf("%d", nextSessionID.Add(1))
	runCtx, cancelRun := context.WithCancel(context.Background())
	sess := &Session{
		cmd:    cmd,
		cancel: cancelRun,
		done:   make(chan struct{}),
	}

	var (
		proxyMu  sync.Mutex
		dnsProxy *splitDNSProxy
	)

	// Start OpenConnect's packet loop before resolving internal hostnames over the tunnel.
	go func() {
		defer close(sess.done)

		rc := C.oc_mainloop(vpninfo)
		unexpected := runCtx.Err() == nil
		cancelRun()

		// Remove NRPT rules before closing the local proxy so Dnscache does not hit a dead port.
		if err := cleanupSessionNRPT(sessionID); err != nil {
			logFn("warning: failed to clean Windows NRPT rules: " + err.Error())
		}
		proxyMu.Lock()
		p := dnsProxy
		dnsProxy = nil
		proxyMu.Unlock()
		if p != nil {
			p.Close()
		}
		if gwCleanup != nil {
			gwCleanup()
		}
		cmd.markClosed()
		C.oc_free(vpninfo)
		logHandle.Delete()

		if rc != 0 && unexpected {
			onEvent(TunnelEvent{Type: EventError, Message: describeMainloopExit(int(rc))})
		}
		onEvent(TunnelEvent{Type: EventDisconnected})
	}()

	// Resolve hostnames, install /32 routes, and start local NRPT split-DNS proxy if needed.
	go func() {
		res, err := installHostnameRoutes(runCtx, hostnameRoutePlan{
			ifIdx:          cfg.ifIdx,
			gwAddr:         cfg.gwAddr,
			directPrefixes: directPrefixes,
			directHosts:    directHosts,
			hostnames:      hostnames,
			wildcards:      wildcards,
			dnsServers:     cfg.dnsServers,
			searchDomains:  cfg.searchDomains,
			logFn:          logFn,
		})
		if runCtx.Err() != nil {
			return
		}
		if err != nil {
			onEvent(TunnelEvent{Type: EventError, Message: err.Error()})
			sess.Stop()
			return
		}
		if len(directPrefixes) == 0 && res.installedCount == 0 && len(wildcards) == 0 {
			onEvent(TunnelEvent{Type: EventError, Message: "no target routes could be resolved or installed"})
			sess.Stop()
			return
		}

		if len(res.namespaces) > 0 {
			p, dnsErr := startSplitDNS(runCtx, sessionID, cfg, res.namespaces, logFn)
			if dnsErr != nil {
				if len(directPrefixes) == 0 && res.installedCount == 0 {
					onEvent(TunnelEvent{Type: EventError, Message: dnsErr.Error()})
					sess.Stop()
					return
				}
				logFn("warning: " + dnsErr.Error())
			} else if p != nil {
				proxyMu.Lock()
				if runCtx.Err() != nil {
					proxyMu.Unlock()
					_ = cleanupSessionNRPT(sessionID)
					p.Close()
					return
				}
				dnsProxy = p
				proxyMu.Unlock()
			}
		}

		if runCtx.Err() != nil {
			return
		}
		onEvent(TunnelEvent{
			Type:     EventConnected,
			VPNIP:    cfg.vpnAddr.String(),
			Resolved: res.resolved,
		})
	}()

	return sess, nil
}

func startSplitDNS(
	ctx context.Context,
	sessionID string,
	cfg tunnelConfig,
	namespaces []string,
	logFn func(string),
) (*splitDNSProxy, error) {
	p, err := startSplitDNSProxy(
		ctx,
		nil,
		dnsEndpoints(cfg.dnsServers),
		namespaces,
		cfg.gwAddr,
		func(ip netip.Addr) error {
			return addRoute(cfg.ifIdx, netip.PrefixFrom(ip, 32))
		},
		logFn,
	)
	if err != nil {
		return nil, fmt.Errorf("split-DNS proxy unavailable: %w", err)
	}

	n, err := applyNRPTRulesIf(sessionID, p.ListenIP(), namespaces, func() bool { return ctx.Err() == nil })
	if err != nil {
		p.Close()
		return nil, fmt.Errorf("register Windows NRPT rules: %w", err)
	}
	if n == 0 {
		p.Close()
		return nil, nil
	}
	logFn(fmt.Sprintf("split-DNS active via %s for %v", p.ListenIP(), namespaces))
	return p, nil
}

type tunnelConfig struct {
	vpnAddr       netip.Addr
	gwAddr        netip.Addr
	ifIdx         int
	mtu           int
	dnsServers    []netip.Addr
	searchDomains []string
}

func callCString(s string, fn func(*C.char) C.int) C.int {
	cs := C.CString(s)
	defer C.free(unsafe.Pointer(cs))
	return fn(cs)
}

func configureOpenConnect(vpninfo *C.struct_openconnect_info, proto Protocol, serverURL, formattedCookie string, tlsOnly bool) error {
	C.oc_set_loglevel(vpninfo, 1) // PRG_INFO

	if rc := callCString(proto.ID, func(cs *C.char) C.int { return C.oc_set_protocol(vpninfo, cs) }); rc != 0 {
		return fmt.Errorf("openconnect_set_protocol(%s) failed (%d)", proto.ID, int(rc))
	}
	if rc := callCString(strings.TrimSpace(serverURL), func(cs *C.char) C.int { return C.oc_parse_url(vpninfo, cs) }); rc != 0 {
		return fmt.Errorf("openconnect_parse_url failed (%d)", int(rc))
	}
	if rc := callCString(formattedCookie, func(cs *C.char) C.int { return C.oc_set_cookie(vpninfo, cs) }); rc != 0 {
		return fmt.Errorf("openconnect_set_cookie failed (%d)", int(rc))
	}
	if tlsOnly {
		// Keep the tunnel on TLS/TCP (for networks where UDP is blocked or unstable).
		C.oc_disable_dtls(vpninfo)
	}
	return nil
}

func readTunnelConfig(vpninfo *C.struct_openconnect_info) (tunnelConfig, error) {
	info := C.oc_ip_info(vpninfo)
	if info == nil || info.addr == nil {
		return tunnelConfig{}, errors.New("VPN server did not assign an IPv4 address")
	}
	vpnAddr, err := netip.ParseAddr(C.GoString(info.addr))
	if err != nil || !vpnAddr.Is4() {
		return tunnelConfig{}, fmt.Errorf("invalid VPN IPv4 address: %q", C.GoString(info.addr))
	}

	var gwAddr netip.Addr
	if info.gateway_addr != nil {
		if addr, err := netip.ParseAddr(C.GoString(info.gateway_addr)); err == nil && addr.Is4() {
			gwAddr = addr
		}
	}

	ifname := C.GoString(C.oc_ifname(vpninfo))
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		return tunnelConfig{}, fmt.Errorf("wintun interface %q not found: %w", ifname, err)
	}
	if iface.Index <= 0 {
		return tunnelConfig{}, fmt.Errorf("wintun interface %q has invalid index %d", ifname, iface.Index)
	}

	mtu := int(info.mtu)
	if mtu < 576 || mtu > 9000 {
		mtu = 1280
	}

	var dnsServers []netip.Addr
	for i := 0; i < 3; i++ {
		if info.dns[i] != nil {
			if addr, err := netip.ParseAddr(C.GoString(info.dns[i])); err == nil && addr.Is4() {
				dnsServers = append(dnsServers, addr)
			}
		}
	}
	var searchDomains []string
	if info.domain != nil {
		searchDomains = strings.Fields(C.GoString(info.domain))
	}

	return tunnelConfig{
		vpnAddr:       vpnAddr,
		gwAddr:        gwAddr,
		ifIdx:         iface.Index,
		mtu:           mtu,
		dnsServers:    dnsServers,
		searchDomains: searchDomains,
	}, nil
}

// Stop sends OC_CMD_CANCEL to openconnect_mainloop and waits up to 5s for Wintun teardown.
// Returns true if teardown finished cleanly before the timeout.
func (s *Session) Stop() bool {
	s.stopOnce.Do(func() {
		s.cancel()
		s.cmd.cancel()
	})
	select {
	case <-s.done:
		return true
	case <-time.After(5 * time.Second):
		return false
	}
}

// describeMainloopExit turns an openconnect_mainloop return code (a negated errno, using
// the MinGW CRT values for the low POSIX codes) into a readable message.
func describeMainloopExit(rc int) string {
	var reason string
	switch rc {
	case -1: // -EPERM
		reason = "session cookie rejected by server"
	case -4: // -EINTR
		reason = "cancelled"
	case -5: // -EIO
		reason = "unrecoverable I/O error"
	case -32: // -EPIPE
		reason = "session terminated by server"
	default:
		return fmt.Sprintf("tunnel closed unexpectedly (code %d)", rc)
	}
	return fmt.Sprintf("tunnel closed: %s (code %d)", reason, rc)
}

func redactSecrets(line string, secrets []string) string {
	for _, s := range secrets {
		if s == "" {
			continue
		}
		line = strings.ReplaceAll(line, s, "[REDACTED]")
	}
	return line
}
