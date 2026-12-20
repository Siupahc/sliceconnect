package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Siupahc/sliceconnect/internal/vpn"
)

// ErrCorrupted indicates that profiles.json exists but could not be parsed as valid JSON.
var ErrCorrupted = errors.New("corrupted profiles file")

// Profile holds the settings for one VPN split-tunnel connection.
type Profile struct {
	Name          string   `json:"name"`
	ServerURL     string   `json:"server_url"`
	Protocol      string   `json:"protocol"`
	Targets       []string `json:"targets"`
	LaunchRDP     bool     `json:"launch_rdp,omitempty"`
	RDPHost       string   `json:"rdp_host,omitempty"`
	RDPFile       string   `json:"rdp_file,omitempty"`
	DisconnectRDP bool     `json:"disconnect_on_rdp_close,omitempty"`
	// TLSOnly disables the UDP data channel (ESP for Juniper/Pulse, DTLS otherwise)
	// and forces all traffic through the TLS connection.
	TLSOnly bool `json:"tls_only,omitempty"`
}

// DefaultProfile returns a blank profile initialized with default values.
func DefaultProfile() Profile {
	return Profile{
		Name:     "New Profile",
		Protocol: vpn.DefaultProtocolID,
	}
}

func (p *Profile) normalize() {
	if strings.TrimSpace(p.Name) == "" {
		p.Name = "Untitled"
	}
	p.ServerURL = vpn.NormalizeServerURL(p.ServerURL)
	if _, err := vpn.LookupProtocol(p.Protocol); err != nil {
		p.Protocol = vpn.DefaultProtocolID
	}
}

// Validate checks that the profile is ready to initiate a VPN connection.
func (p Profile) Validate() error {
	if strings.TrimSpace(p.Name) == "" {
		return errors.New("profile name is required")
	}
	if _, err := vpn.ValidateConnection(p.ServerURL, p.Protocol, p.Targets); err != nil {
		return err
	}
	if p.LaunchRDP {
		host := strings.TrimSpace(p.RDPHost)
		if host != "" {
			if strings.ContainsAny(host, "/*") || strings.HasPrefix(host, ".") {
				return fmt.Errorf("RDP host must be a single host or IPv4 address: %q", host)
			}
			if err := vpn.ValidateTarget(host); err != nil {
				return fmt.Errorf("invalid RDP host: %w", err)
			}
		} else if strings.TrimSpace(p.RDPFile) == "" && len(p.Targets) > 0 {
			first := strings.TrimSpace(p.Targets[0])
			if strings.ContainsAny(first, "/*") || strings.HasPrefix(first, ".") {
				return errors.New("RDP requires an explicit RDP host, a .rdp file, or a single host as the first target")
			}
		}
	}
	return nil
}

// ParseTargets splits a target list separated by commas, semicolons, or whitespace into unique entries.
func ParseTargets(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	seen := make(map[string]struct{}, len(fields))
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if _, dup := seen[f]; dup {
			continue
		}
		seen[f] = struct{}{}
		out = append(out, f)
	}
	return out
}

func FormatTargets(targets []string) string {
	return strings.Join(targets, ", ")
}

// Dir returns the application data directory %APPDATA%\SliceConnect.
func Dir() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("locate user config directory: %w", err)
	}
	return filepath.Join(dir, "SliceConnect"), nil
}

// Path returns the default path %APPDATA%\SliceConnect\profiles.json.
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "profiles.json"), nil
}

// Load reads saved profiles from path. Returns an empty slice if the file does not exist.
func Load(path string) ([]Profile, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read profiles: %w", err)
	}

	var profiles []Profile
	if err := json.Unmarshal(data, &profiles); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupted, err)
	}
	for i := range profiles {
		profiles[i].normalize()
	}
	return profiles, nil
}

// BackupCorrupted renames a corrupted profiles file to a timestamped .bak file.
func BackupCorrupted(path string) (string, error) {
	bak := fmt.Sprintf("%s.%s.bak", path, time.Now().Format("20060102-150405"))
	if err := os.Rename(path, bak); err != nil {
		return "", fmt.Errorf("backup corrupted profiles: %w", err)
	}
	return bak, nil
}

// Save writes profiles atomically to path.
func Save(path string, profiles []Profile) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	data, err := json.MarshalIndent(profiles, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal profiles: %w", err)
	}

	tmp, err := os.CreateTemp(dir, "profiles-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("close temp config file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("replace config file: %w", err)
	}
	return nil
}
