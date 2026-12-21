#!/usr/bin/env bash
# Builds the runtime DLLs SliceConnect needs into bin/:
#   - libopenconnect-5.dll from the latest signed upstream release (or $OPENCONNECT_VERSION),
#     compiled with MSYS2 UCRT64, plus every non-system DLL it depends on;
#   - wintun.dll from the pinned official Wintun release.
# License files go to bin/licenses/ and the exact versions to bin/RUNTIME-VERSIONS.txt.
# Also refreshes the vendored internal/vpn/openconnect.h from the same release (skipped when
# RUNTIME_BIN_DIR is set, so side builds never touch the source tree).
#
# Run from an MSYS2 UCRT64 shell (CI: msys2/setup-msys2 with msystem UCRT64). Needs:
#   make tar gnupg git unzip mingw-w64-ucrt-x86_64-{gcc,pkgconf,gnutls,libxml2,zlib,lz4,ntldd}
set -euo pipefail
export LC_ALL=C # stable, English tool output (pacman -Qi field names, sort order)

OPENCONNECT_GIT="https://gitlab.com/openconnect/openconnect.git"
OPENCONNECT_DOWNLOAD="https://www.infradead.org/openconnect/download"
# David Woodhouse's release signing key, as published on
# https://www.infradead.org/openconnect/download.html (copy in scripts/keys/).
OPENCONNECT_KEY_FPR="BE07D9FD54809AB2C4B0FF5F63762CDA67E2F359"
# Never ship anything older, even if the (unauthenticated) tag listing is stale or tampered
# with: older releases are signed by the same key. Raise it when a release fixes something
# SliceConnect depends on.
MIN_OPENCONNECT_VERSION="9.21"

WINTUN_VERSION="0.14.1"
WINTUN_SHA256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

# Override with e.g. CURL=/c/Windows/System32/curl.exe when a local TLS-inspecting proxy or
# antivirus breaks MSYS2's OpenSSL trust store (downloads are verified independently anyway).
CURL="${CURL:-curl}"

log() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[[ "${MSYSTEM:-}" == "UCRT64" ]] || die "run this from an MSYS2 UCRT64 shell (MSYSTEM=${MSYSTEM:-unset})"
: "${MINGW_PREFIX:?MINGW_PREFIX not set}"

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin_dir="${RUNTIME_BIN_DIR:-$repo_root/bin}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# --- Resolve version --------------------------------------------------------------------
version="${OPENCONNECT_VERSION:-}"
if [[ -z "$version" ]]; then
	log "Looking up latest OpenConnect release tag"
	tags="$(git ls-remote --tags --refs "$OPENCONNECT_GIT" 'v*')" || die "git ls-remote failed"
	# Stable releases only: vX.Y or vX.Y.Z, excluding the vX.99 pre-release convention.
	version="$(sed -En 's|.*refs/tags/v([0-9]+\.[0-9]+(\.[0-9]+)?)$|\1|p' <<<"$tags" |
		grep -Ev '^[0-9]+\.99(\.|$)' | sort -V | tail -n 1 || true)"
fi
version="${version#v}"
[[ "$version" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "invalid OpenConnect version: '$version'"
printf '%s\n%s\n' "$MIN_OPENCONNECT_VERSION" "$version" | sort -VC ||
	die "OpenConnect $version is older than the minimum $MIN_OPENCONNECT_VERSION"
log "OpenConnect version: $version"

# --- Download and verify ----------------------------------------------------------------
tarball="openconnect-$version.tar.gz"
log "Downloading $tarball"
"$CURL" -fsSL --retry 3 -o "$work/$tarball" "$OPENCONNECT_DOWNLOAD/$tarball"
"$CURL" -fsSL --retry 3 -o "$work/$tarball.asc" "$OPENCONNECT_DOWNLOAD/$tarball.asc"

log "Verifying signature (key $OPENCONNECT_KEY_FPR)"
export GNUPGHOME="$work/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME" 2>/dev/null || true
gpg --batch --quiet --import "$repo_root/scripts/keys/openconnect-release.asc"
gpg_rc=0
status="$(gpg --batch --status-fd 1 --verify "$work/$tarball.asc" "$work/$tarball" 2>"$work/gpg.err")" || gpg_rc=$?
status="$(tr -d '\r' <<<"$status")"
# Require a good, non-expired, non-revoked signature (gpg exit 0 + GOODSIG) whose VALIDSIG
# primary-key fingerprint (field 12; a signing subkey of the pinned key is fine) is pinned.
if [[ $gpg_rc -ne 0 ]] ||
	! grep -q '^\[GNUPG:\] GOODSIG ' <<<"$status" ||
	! awk -v fpr="$OPENCONNECT_KEY_FPR" '$1 == "[GNUPG:]" && $2 == "VALIDSIG" && NF == 12 && $12 == fpr { ok = 1 } END { exit !ok }' <<<"$status"; then
	cat "$work/gpg.err" >&2
	printf '%s\n' "$status" >&2
	die "signature verification failed for $tarball (gpg exit $gpg_rc)"
fi
unset GNUPGHOME

# --- Build ------------------------------------------------------------------------------
log "Building libopenconnect $version"
tar -xzf "$work/$tarball" -C "$work"
src="$work/openconnect-$version"
prefix="$work/prefix" # never installed into; keeps libtool from defaulting to /ucrt64
# mingw-w64 >= 15 dropped include/sec_api/ (its declarations now live in <stdlib.h>), but
# openconnect's compat.c still includes <sec_api/stdlib_s.h>. Provide a shim when missing.
if [[ ! -f "$MINGW_PREFIX/include/sec_api/stdlib_s.h" ]]; then
	mkdir -p "$work/compat-include/sec_api"
	printf '#include <stdlib.h>\n' > "$work/compat-include/sec_api/stdlib_s.h"
	export CPPFLAGS="-I$work/compat-include ${CPPFLAGS:-}"
fi
(
	cd "$src"
	# --with-vpnc-script only sets the openconnect CLI default (main.c); SliceConnect passes
	# NULL to openconnect_setup_tun_device, so the library never runs a script.
	./configure --prefix="$prefix" \
		--with-vpnc-script=vpnc-script-win.js \
		--disable-nls --disable-nsis-installer --disable-static \
		--without-libproxy --without-stoken --without-libpskc \
		--without-libpcsclite --without-gssapi
	# Only the shared library: the default target also builds the CLI and Windows installer
	# pieces, which download extra files (vpnc-script-win.js, wintun) we do not need.
	make -j"$(nproc)" libopenconnect.la
)

# --- Collect DLLs -----------------------------------------------------------------------
log "Collecting runtime DLLs into bin/"
mkdir -p "$bin_dir"
rm -f "$bin_dir"/*.dll "$bin_dir/LICENSE.txt" "$bin_dir/RUNTIME-VERSIONS.txt"
rm -rf "$bin_dir/licenses"
mkdir -p "$bin_dir/licenses"

oc_dll="$src/.libs/libopenconnect-5.dll"
[[ -f "$oc_dll" ]] || die "libopenconnect-5.dll not produced by the build"
cp "$oc_dll" "$bin_dir/"

mingw_bin_win="$(cygpath -m "$MINGW_PREFIX/bin")"
# Capture first so an ntldd failure aborts here (errors inside <(...) are not caught by set -e).
ntldd_out="$(ntldd -R "$oc_dll")" || die "ntldd failed on $oc_dll"
mapfile -t deps < <(tr -d '\r' <<<"$ntldd_out" |
	sed -n 's/^[[:space:]]*\([^[:space:]]*\.[dD][lL][lL]\) => \(.*\) (0x[0-9a-fA-F]*)$/\1|\2/p' |
	sort -u)
[[ ${#deps[@]} -gt 0 ]] || die "ntldd reported no dependencies for $oc_dll"
declare -A dep_pkgs=()
for entry in "${deps[@]}"; do
	name="${entry%%|*}"
	path="$(cygpath -m "${entry#*|}")"
	# Only ship MSYS2-provided DLLs; Windows system DLLs stay on the machine.
	[[ "${path,,}" == "${mingw_bin_win,,}/"* ]] || continue
	cp "$MINGW_PREFIX/bin/$name" "$bin_dir/"
	pkg="$(pacman -Qqo "$MINGW_PREFIX/bin/$name")"
	dep_pkgs["$pkg"]=1
done

# --- Licenses ---------------------------------------------------------------------------
mkdir -p "$bin_dir/licenses/openconnect"
cp "$src"/COPYING.LGPL "$bin_dir/licenses/openconnect/"
for pkg in "${!dep_pkgs[@]}"; do
	mkdir -p "$bin_dir/licenses/$pkg"
	while IFS= read -r f; do
		if [[ -f "$f" ]]; then
			cp "$f" "$bin_dir/licenses/$pkg/"
		fi
	done < <(pacman -Qlq "$pkg" | grep '/share/licenses/' || true)
	# Always record the package's declared license and upstream URL; some MSYS2 packages
	# (gnutls, gmp, nettle, ...) ship no license file at all.
	pacman -Qi "$pkg" | grep -E '^(Name|Version|Licenses|URL) ' > "$bin_dir/licenses/$pkg/PACKAGE-INFO.txt"
done

# --- Wintun -----------------------------------------------------------------------------
log "Fetching wintun $WINTUN_VERSION"
wintun_zip="$work/wintun-$WINTUN_VERSION.zip"
"$CURL" -fsSL --retry 3 -o "$wintun_zip" "https://www.wintun.net/builds/wintun-$WINTUN_VERSION.zip"
echo "$WINTUN_SHA256  $wintun_zip" | sha256sum -c --quiet - || die "wintun checksum mismatch"
unzip -q -o "$wintun_zip" "wintun/bin/amd64/wintun.dll" "wintun/LICENSE.txt" -d "$work"
cp "$work/wintun/bin/amd64/wintun.dll" "$bin_dir/"
mkdir -p "$bin_dir/licenses/wintun"
cp "$work/wintun/LICENSE.txt" "$bin_dir/licenses/wintun/"

# --- Smoke test ---------------------------------------------------------------------------
# Load the DLL the way SliceConnect does (LOAD_WITH_ALTERED_SEARCH_PATH) from a PATH without
# MSYS2, so a dependency missed by ntldd fails here instead of on a user's machine.
log "Smoke-testing libopenconnect-5.dll load without MSYS2 on PATH"
cat > "$work/loadtest.c" <<'C'
#include <windows.h>
#include <stdio.h>
int wmain(int argc, wchar_t **argv) {
	if (argc != 2) return 2;
	HMODULE h = LoadLibraryExW(argv[1], NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
	if (!h) { fprintf(stderr, "LoadLibraryExW failed: win32 error %lu\n", GetLastError()); return 1; }
	typedef int (*init_ssl_fn)(void);
	init_ssl_fn init = (init_ssl_fn)GetProcAddress(h, "openconnect_init_ssl");
	if (!init || init() != 0) { fprintf(stderr, "openconnect_init_ssl failed\n"); return 1; }
	return 0;
}
C
gcc -municode -static -o "$work/loadtest.exe" "$work/loadtest.c"
PATH="/c/Windows/System32:/c/Windows" "$work/loadtest.exe" "$(cygpath -wa "$bin_dir/libopenconnect-5.dll")" ||
	die "libopenconnect-5.dll failed to load from $bin_dir (missing dependency?)"

# --- Vendored header --------------------------------------------------------------------
# The Go code types every libopenconnect call through internal/vpn/openconnect.h, so keep it
# identical to the release we ship: an incompatible API change then fails the Go build. Done
# only after the DLL passed the smoke test, and never for a side build into RUNTIME_BIN_DIR.
vendored_header="$repo_root/internal/vpn/openconnect.h"
[[ -f "$src/openconnect.h" ]] || die "openconnect.h not found in $src"
src_hash="$(sha256sum <"$src/openconnect.h" | cut -d' ' -f1)" # no cmp in base MSYS2
vendored_hash=""
if [[ -f "$vendored_header" ]]; then
	vendored_hash="$(sha256sum <"$vendored_header" | cut -d' ' -f1)"
fi
if [[ "$src_hash" == "$vendored_hash" ]]; then
	log "internal/vpn/openconnect.h already matches openconnect $version"
elif [[ -n "${RUNTIME_BIN_DIR:-}" ]]; then
	log "warning: internal/vpn/openconnect.h differs from openconnect $version; not updated because RUNTIME_BIN_DIR is set"
else
	cp "$src/openconnect.h" "$vendored_header"
	log "Updated internal/vpn/openconnect.h to openconnect $version (commit it)"
fi

# --- Manifest ---------------------------------------------------------------------------
{
	echo "openconnect $version (built from signed upstream release)"
	echo "wintun $WINTUN_VERSION"
	for pkg in $(printf '%s\n' "${!dep_pkgs[@]}" | sort); do
		pacman -Q "$pkg"
	done
} > "$bin_dir/RUNTIME-VERSIONS.txt"

log "Done:"
sed 's/^/    /' "$bin_dir/RUNTIME-VERSIONS.txt"
ls -1 "$bin_dir"/*.dll | sed 's|.*/|    |'
