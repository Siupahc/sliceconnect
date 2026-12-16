package vpn

import "testing"

func TestProtocolsAndCookieFormat(t *testing.T) {
	cases := []struct {
		id    string
		raw   string
		want  string
		ready string
	}{
		{"nc", "abc123", "DSID=abc123", ""},
		{"nc", "DSID=abc123", "DSID=abc123", ""},
		{"pulse", "tok", "tok", ""},
		{"fortinet", "xyz", "SVPNCOOKIE=xyz", ""},
		{"f5", "sess", "MRHSession=sess", "F5_ST"},
		{"anyconnect", "rawtoken", "rawtoken", ""},
	}
	for _, tc := range cases {
		p, err := LookupProtocol(tc.id)
		if err != nil {
			t.Fatalf("LookupProtocol(%q) error = %v", tc.id, err)
		}
		if got := p.FormatCookie(tc.raw); got != tc.want {
			t.Errorf("%s FormatCookie(%q) = %q, want %q", tc.id, tc.raw, got, tc.want)
		}
		if p.ReadyCookie != tc.ready {
			t.Errorf("%s ReadyCookie = %q, want %q", tc.id, p.ReadyCookie, tc.ready)
		}
	}

	if _, err := LookupProtocol("unknown"); err == nil {
		t.Fatal("expected error for unknown protocol")
	}
}

func TestValidateConnectionAndCookie(t *testing.T) {
	if _, err := ValidateConnection("https://vpn.example.com", "nc", []string{"WORKSTATION-01", "*.corp.local", ".ad.example.com", "10.42.0.0/16"}); err != nil {
		t.Fatalf("expected valid connection, got %v", err)
	}

	badTargets := []string{"", "0.0.0.0/0", "0.0.0.0/1", "128.0.0.0/1", "127.0.0.1", "127.0.0.0/8", "169.254.1.1", "224.0.0.1", "10.42.1.256", "999.1.2.3", "::1", "--opt", "*", "*.", "*.com", ".ch", "a.*.corp.local"}
	for _, target := range badTargets {
		if err := ValidateTarget(target); err == nil {
			t.Errorf("ValidateTarget(%q) should fail", target)
		}
	}

	badCookies := []string{"", "abc\ndef", "abc;def", "has space", "ctrl\x01char"}
	for _, c := range badCookies {
		if err := ValidateCookie(c); err == nil {
			t.Errorf("ValidateCookie(%q) should fail", c)
		}
	}
	if err := ValidateCookie("a+b/c=123"); err != nil {
		t.Fatalf("ValidateCookie valid token failed: %v", err)
	}
}
