<img src="internal/ui/assets/icon.png" alt="SliceConnect" width="64">

# SliceConnect

[![Build](https://github.com/Siupahc/sliceconnect/actions/workflows/release.yml/badge.svg)](https://github.com/Siupahc/sliceconnect/actions/workflows/release.yml)
[![Release](https://img.shields.io/github/v/release/Siupahc/sliceconnect)](https://github.com/Siupahc/sliceconnect/releases/latest)

Small Windows OpenConnect GUI for selective split-tunneling: only the hosts, domains, or subnets you list go through the VPN, instead of taking over your whole network and DNS.

Built for corporate VPNs with SSO/2FA (Juniper/Pulse, Fortinet, F5, AnyConnect) where you only need to reach a workstation or a few internal IPs, with optional Remote Desktop (`mstsc.exe`) launch once connected.

<img src="docs/screenshot.png" alt="SliceConnect UI" width="460">

## Usage

Download the latest [`sliceconnect-windows-amd64.zip`](https://github.com/Siupahc/sliceconnect/releases/latest/download/sliceconnect-windows-amd64.zip) from [Releases](https://github.com/Siupahc/sliceconnect/releases/latest), unzip it, and run `sliceconnect.exe` (Windows 10/11 64-bit; prompts for UAC at launch to manage the Wintun adapter and routes).

1. Enter your VPN URL, protocol, and comma-separated targets (`WORKSTATION-01, *.corp.local, 10.42.0.0/16`).
2. Click **Connect** and sign in through the WebView2 popup.
3. Only the listed targets go through the VPN; everything else stays on your normal connection.

Tunnel traffic uses the server's UDP channel (ESP for Ivanti/Pulse, DTLS otherwise) when available and falls back to TLS automatically; tick **TLS only** in a profile to force TLS.

Hostname and wildcard domain targets (`*.corp.local`) are routed through a local split-DNS proxy registered via volatile Windows NRPT rules, installing `/32` routes on demand and cleaning up automatically on disconnect without changing your network adapter's DNS servers. Note that domains resolving to shared CDN IPs will route those IPs through the VPN while connected.

Profiles are saved in `%APPDATA%\SliceConnect\profiles.json`; timestamped logs are written to `%APPDATA%\SliceConnect\logs\` (last 14 days kept, **Log Folder** button opens it).

## Building from source

Requires Go 1.27+, GNU Make, a 64-bit MinGW-w64 GCC toolchain (including `windres`), and the runtime DLLs (`libopenconnect-5.dll` + dependencies and `wintun.dll`) in `bin/`.

The runtime DLLs are built by `scripts/build-runtime.sh` from an [MSYS2](https://www.msys2.org/) UCRT64 shell. It compiles the latest signed upstream OpenConnect release (GPG-verified against the key in `scripts/keys/`; set `OPENCONNECT_VERSION=9.21` to pin one), refreshes the vendored `internal/vpn/openconnect.h` from that same release (the Go code is typed through it, so an incompatible API change fails the build; commit the header if it changed), copies every MSYS2 DLL it depends on plus the pinned Wintun release, and writes `bin/RUNTIME-VERSIONS.txt`. CI does the same on every build.

```bash
pacman -S --needed make tar gnupg git unzip mingw-w64-ucrt-x86_64-{gcc,pkgconf,gnutls,libxml2,zlib,lz4,ntldd}
bash scripts/build-runtime.sh
```

Then:

```powershell
make build   # sliceconnect.exe
make lint    # golangci-lint
make test    # run tests
make dist    # dist/sliceconnect-windows-amd64.zip + .sha256
```

## Disclaimer

SliceConnect is provided as-is, without warranty of any kind. Using a third-party VPN client or split-tunneling may not be permitted by your organization's IT or security policies; you are solely responsible for ensuring its use is authorized in your environment.

## License

MIT, see [LICENSE](LICENSE). `internal/vpn/openconnect.h` is vendored unmodified from OpenConnect under LGPL-2.1 (see `internal/vpn/COPYING.LGPL`). Release archives redistribute OpenConnect and dependency DLLs (LGPL-2.1 and others; see `bin/licenses/` and `bin/RUNTIME-VERSIONS.txt`) and prebuilt `wintun.dll` (Wintun binary license, [wintun.net](https://www.wintun.net/)).
