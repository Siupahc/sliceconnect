package vpn

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// DefaultProtocolID is used when a profile has no protocol selected.
const DefaultProtocolID = "nc"

// Protocol maps an OpenConnect protocol identifier to its UI label and auth cookie rules.
type Protocol struct {
	ID           string
	Label        string
	CookieName   string
	CookiePrefix string // Prefix expected by libopenconnect, if any.
	ReadyCookie  string // Optional companion cookie required before auth is complete.
}

// FormatCookie formats a raw cookie value as expected by openconnect_set_cookie.
func (p Protocol) FormatCookie(value string) string {
	value = strings.TrimSpace(value)
	if p.CookiePrefix == "" || strings.HasPrefix(value, p.CookiePrefix) {
		return value
	}
	return p.CookiePrefix + value
}

var supportedProtocols = [...]Protocol{
	{ID: "nc", Label: "Ivanti / Pulse (nc)", CookieName: "DSID", CookiePrefix: "DSID="},
	{ID: "pulse", Label: "Pulse Connect Secure", CookieName: "DSID"},
	{ID: "fortinet", Label: "Fortinet", CookieName: "SVPNCOOKIE", CookiePrefix: "SVPNCOOKIE="},
	{ID: "f5", Label: "F5 Big-IP", CookieName: "MRHSession", CookiePrefix: "MRHSession=", ReadyCookie: "F5_ST"},
	{ID: "anyconnect", Label: "Cisco AnyConnect", CookieName: "webvpn"},
}

// LookupProtocol finds a protocol by its OpenConnect identifier.
func LookupProtocol(id string) (Protocol, error) {
	for _, p := range supportedProtocols {
		if p.ID == id {
			return p, nil
		}
	}
	return Protocol{}, fmt.Errorf("unsupported protocol: %q", id)
}

// ProtocolAt returns the protocol at UI index idx, falling back to the default protocol.
func ProtocolAt(idx int) Protocol {
	if idx >= 0 && idx < len(supportedProtocols) {
		return supportedProtocols[idx]
	}
	return supportedProtocols[0]
}

// ProtocolIndex returns the UI index for a protocol ID, or 0 if unknown.
func ProtocolIndex(id string) int {
	for i, p := range supportedProtocols {
		if p.ID == id {
			return i
		}
	}
	return 0
}

func ProtocolLabels() []string {
	labels := make([]string, len(supportedProtocols))
	for i, p := range supportedProtocols {
		labels[i] = p.Label
	}
	return labels
}

// ValidateConnection validates the server URL, protocol, and routing targets.
func ValidateConnection(serverURL, protocol string, targets []string) (Protocol, error) {
	if err := ValidateServerURL(serverURL); err != nil {
		return Protocol{}, err
	}
	proto, err := LookupProtocol(protocol)
	if err != nil {
		return Protocol{}, err
	}
	if len(targets) == 0 {
		return Protocol{}, errors.New("at least one routing target is required")
	}
	for _, t := range targets {
		if err := ValidateTarget(t); err != nil {
			return Protocol{}, err
		}
	}
	return proto, nil
}

// NormalizeServerURL trims raw and prepends https:// when no scheme is given,
// so users can type a bare host such as "vpn.example.com" or "vpn.example.com:8443/portal".
// Values that already carry a scheme (including http://) are returned unchanged for
// ValidateServerURL to accept or reject.
func NormalizeServerURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "://") {
		return raw
	}
	return "https://" + strings.TrimLeft(raw, "/")
}

// ValidateServerURL ensures raw is a well-formed https:// URL.
func ValidateServerURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("VPN server URL is required")
	}
	if strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("VPN server URL must not contain whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("VPN server URL is invalid")
	}
	if u.Scheme != "https" {
		return errors.New("VPN server URL must use https")
	}
	if u.User != nil {
		return errors.New("VPN server URL must not contain credentials")
	}
	host := u.Hostname()
	if host == "" || strings.HasPrefix(host, "-") || strings.HasPrefix(host, ".") {
		return fmt.Errorf("VPN server host %q is invalid", host)
	}
	if strings.IndexFunc(host, func(r rune) bool { return !isServerHostRune(r) }) >= 0 {
		return fmt.Errorf("VPN server host %q is invalid", host)
	}
	return nil
}

// isServerHostRune reports whether r may appear in a DNS name or IPv4/IPv6 literal.
func isServerHostRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return true
	default:
		return r == '-' || r == '.' || r == ':'
	}
}

// ValidateCookie ensures the captured cookie value is non-empty and free of control characters.
func ValidateCookie(cookie string) error {
	if cookie == "" {
		return errors.New("authentication cookie is empty")
	}
	for i := 0; i < len(cookie); i++ {
		b := cookie[i]
		if b <= 0x20 || b >= 0x7f || b == ';' {
			return errors.New("authentication cookie contains invalid characters")
		}
	}
	return nil
}

// ValidateTarget checks that t is a valid routable IPv4 address, split-tunnel IPv4 CIDR,
// hostname, or wildcard domain (e.g. *.corp.local or .corp.local).
func ValidateTarget(t string) error {
	t = strings.TrimSpace(t)
	if t == "" {
		return errors.New("empty target")
	}
	if strings.Contains(t, ":") {
		return fmt.Errorf("IPv6 targets are not supported: %q", t)
	}
	if strings.HasPrefix(t, "*.") || strings.HasPrefix(t, ".") {
		if _, ok := parseWildcardDomain(t); !ok {
			return fmt.Errorf("invalid wildcard domain: %q (use e.g. *.corp.local)", t)
		}
		return nil
	}
	if p, err := netip.ParsePrefix(t); err == nil {
		if p.Bits() <= 1 {
			return fmt.Errorf("prefix %q is too broad for split-tunnel mode", t)
		}
		addr := p.Masked().Addr()
		if addr.IsLoopback() || addr.IsMulticast() || addr.IsLinkLocalUnicast() {
			return fmt.Errorf("non-routable target prefix: %q", t)
		}
		return nil
	}
	if strings.Contains(t, "/") {
		return fmt.Errorf("invalid CIDR prefix: %q", t)
	}
	if addr, err := netip.ParseAddr(t); err == nil {
		if addr.IsLoopback() || addr.IsMulticast() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() {
			return fmt.Errorf("non-routable IPv4 address: %q", t)
		}
		return nil
	}
	if !isValidHostname(t) {
		return fmt.Errorf("invalid hostname: %q", t)
	}
	return nil
}

// parseWildcardDomain parses "*.corp.local" or ".corp.local" into canonical NRPT suffix
// ".corp.local". Requires at least two domain labels to avoid hijacking whole TLDs.
func parseWildcardDomain(t string) (string, bool) {
	var dom string
	switch {
	case strings.HasPrefix(t, "*."):
		dom = strings.TrimPrefix(t, "*.")
	case strings.HasPrefix(t, "."):
		dom = strings.TrimPrefix(t, ".")
	default:
		return "", false
	}
	if !strings.Contains(dom, ".") || !isValidHostname(dom) {
		return "", false
	}
	return "." + strings.ToLower(dom), true
}

func isValidHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	// Reject all-numeric final labels (e.g. malformed IPv4 "10.42.1.256").
	last := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			allDigits = false
			break
		}
	}
	return !allDigits
}
