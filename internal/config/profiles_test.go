package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseTargets(t *testing.T) {
	got := ParseTargets("WORKSTATION-01, 10.42.0.0/16 ; WORKSTATION-01\n10.42.1.5")
	want := []string{"WORKSTATION-01", "10.42.0.0/16", "10.42.1.5"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseTargets() = %v, want %v", got, want)
	}
}

func TestProfileValidate(t *testing.T) {
	valid := Profile{
		Name:      "Lab",
		ServerURL: "https://vpn.example.com",
		Protocol:  "nc",
		Targets:   []string{"WORKSTATION-01", "10.42.0.0/16"},
		LaunchRDP: true,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("expected valid profile, got %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Profile)
	}{
		{"empty name", func(p *Profile) { p.Name = " " }},
		{"http scheme", func(p *Profile) { p.ServerURL = "http://vpn.example.com" }},
		{"leading dash url", func(p *Profile) { p.ServerURL = "--script=evil.exe" }},
		{"unknown protocol", func(p *Profile) { p.Protocol = "wireguard" }},
		{"no targets", func(p *Profile) { p.Targets = nil }},
		{"default route target", func(p *Profile) { p.Targets = []string{"0.0.0.0/0"} }},
		{"loopback target", func(p *Profile) { p.Targets = []string{"127.0.0.1"} }},
		{"ipv6 target", func(p *Profile) { p.Targets = []string{"fe80::1"} }},
		{"dash target", func(p *Profile) { p.Targets = []string{"--bad"} }},
		{"rdp host subnet", func(p *Profile) { p.RDPHost = "10.42.0.0/16" }},
		{"rdp host wildcard", func(p *Profile) { p.RDPHost = "*.corp.local" }},
		{"rdp host invalid", func(p *Profile) { p.RDPHost = "10.42.1.256" }},
		{"rdp wildcard first target without host or file", func(p *Profile) { p.Targets = []string{"*.corp.local"} }},
	}
	for _, tc := range cases {
		p := valid
		tc.mutate(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: expected validation error, got nil", tc.name)
		}
	}
}

func TestSaveLoadAndBackupCorrupted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "SliceConnect", "profiles.json")

	empty, err := Load(path)
	if err != nil || len(empty) != 0 {
		t.Fatalf("Load missing file = (%v, %v), want empty nil err", empty, err)
	}

	in := []Profile{
		{
			Name:          "Work",
			ServerURL:     "https://vpn.example.com",
			Protocol:      "nc",
			Targets:       []string{"WORKSTATION-01", "10.42.0.0/16"},
			LaunchRDP:     true,
			RDPHost:       "WORKSTATION-01",
			RDPFile:       `C:\Users\alice\work.rdp`,
			DisconnectRDP: true,
			TLSOnly:       true,
		},
	}
	if err := Save(path, in); err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	out, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if !reflect.DeepEqual(out, in) {
		t.Fatalf("roundtrip mismatch:\ngot:  %+v\nwant: %+v", out, in)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved profiles: %v", err)
	}
	if !strings.Contains(string(raw), `"tls_only": true`) {
		t.Fatalf("saved profiles missing tls_only: %s", raw)
	}

	if err := os.WriteFile(path, []byte("{broken json"), 0o600); err != nil {
		t.Fatalf("write corrupted: %v", err)
	}
	if _, err := Load(path); !errors.Is(err, ErrCorrupted) {
		t.Fatalf("expected ErrCorrupted, got %v", err)
	}
	bak, err := BackupCorrupted(path)
	if err != nil {
		t.Fatalf("BackupCorrupted() error = %v", err)
	}
	data, err := os.ReadFile(bak)
	if err != nil || string(data) != "{broken json" {
		t.Fatalf("backup mismatch: %q, err=%v", string(data), err)
	}
}
