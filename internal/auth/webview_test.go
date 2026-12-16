//go:build windows

package auth

import "testing"

func TestResolveCookieServerURL(t *testing.T) {
	cases := []struct {
		name       string
		origURL    string
		origHost   string
		cookieDom  string
		currentSrc string
		wantURL    string
		wantOK     bool
	}{
		{
			name:       "exact host match preserves custom path and port",
			origURL:    "https://vpn.example.com:8443/portal",
			origHost:   "vpn.example.com",
			cookieDom:  "vpn.example.com",
			currentSrc: "https://vpn.example.com:8443/dana/home/starter0.cgi",
			wantURL:    "https://vpn.example.com:8443/portal",
			wantOK:     true,
		},
		{
			name:       "wildcard parent domain matches original host",
			origURL:    "https://vpn.example.com",
			origHost:   "vpn.example.com",
			cookieDom:  ".example.com",
			currentSrc: "https://vpn.example.com/home",
			wantURL:    "https://vpn.example.com",
			wantOK:     true,
		},
		{
			name:       "redirected GSLB gateway updates target URL",
			origURL:    "https://vpn.example.com",
			origHost:   "vpn.example.com",
			cookieDom:  "vpn-eu.example.com",
			currentSrc: "https://vpn-eu.example.com/dana/home/index.cgi",
			wantURL:    "https://vpn-eu.example.com",
			wantOK:     true,
		},
		{
			name:       "wildcard parent cookie follows GSLB redirect",
			origURL:    "https://vpn.example.com",
			origHost:   "vpn.example.com",
			cookieDom:  ".example.com",
			currentSrc: "https://vpn-eu.example.com/dana/home/index.cgi",
			wantURL:    "https://vpn-eu.example.com",
			wantOK:     true,
		},
		{
			name:       "unrelated cookie domain rejected",
			origURL:    "https://vpn.example.com",
			origHost:   "vpn.example.com",
			cookieDom:  "evil.other.net",
			currentSrc: "https://login.idp.net/auth",
			wantURL:    "",
			wantOK:     false,
		},
		{
			name:       "non-https current source rejected",
			origURL:    "https://vpn.example.com",
			origHost:   "vpn.example.com",
			cookieDom:  "vpn-eu.example.com",
			currentSrc: "http://vpn-eu.example.com/login",
			wantURL:    "",
			wantOK:     false,
		},
		{
			name:       "suffix trick without dot boundary rejected",
			origURL:    "https://vpn.example.com",
			origHost:   "vpn.example.com",
			cookieDom:  ".badexample.com",
			currentSrc: "https://vpn.example.com",
			wantURL:    "",
			wantOK:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotURL, ok := resolveCookieServerURL(tc.origURL, tc.origHost, tc.cookieDom, tc.currentSrc)
			if ok != tc.wantOK || gotURL != tc.wantURL {
				t.Fatalf("resolveCookieServerURL() = (%q, %v), want (%q, %v)", gotURL, ok, tc.wantURL, tc.wantOK)
			}
		})
	}
}
