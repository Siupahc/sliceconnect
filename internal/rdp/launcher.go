package rdp

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Launch starts mstsc.exe targeting targetIP and/or an optional .rdp file.
// When both are provided, /v:<targetIP> overrides the server address in the .rdp file
// so Windows does not need internal VPN DNS to resolve the hostname.
func Launch(targetIP, rdpFile string) (*exec.Cmd, error) {
	targetIP = strings.TrimSpace(targetIP)
	rdpFile = strings.TrimSpace(rdpFile)

	var args []string
	if rdpFile != "" {
		args = append(args, rdpFile)
	}
	if targetIP != "" {
		args = append(args, "/v:"+targetIP)
	}
	if len(args) == 0 {
		return nil, errors.New("no target IP or .rdp file provided for mstsc")
	}

	cmd := exec.Command("mstsc.exe", args...)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start mstsc.exe: %w", err)
	}
	return cmd, nil
}
