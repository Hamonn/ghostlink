#!/bin/sh
# Installs (or removes) GhostLink on Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/Hamonn/ghostlink/main/scripts/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/Hamonn/ghostlink/main/scripts/install.sh | sh -s -- --service
#   sh scripts/install.sh [options]          # from a checkout
#
# Options:
#   --prefix DIR     install the binary into DIR (default: ~/.local/bin)
#   --version vX.Y.Z install that release instead of the latest
#   --source         build from source even if a release exists (needs go, git)
#   --service        also start the daemon at login (systemd user service)
#   --uninstall      remove the binary and the service (keeps keys, chats, files)
#
# A release binary is checked against the release's SHA-256 checksums before
# it is installed. Without a release, GhostLink is built from source.
set -eu

REPO="Hamonn/ghostlink"
PREFIX="${HOME}/.local/bin"
VERSION=""
SOURCE=0
SERVICE=0
UNINSTALL=0
UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
UNIT="${UNIT_DIR}/ghostlink.service"

say() { printf '%s\n' "ghostlink-install: $*"; }
die() { printf '%s\n' "ghostlink-install: error: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
	cat <<'EOF'
Usage: install.sh [--prefix DIR] [--version vX.Y.Z] [--source] [--service] [--uninstall]

  --prefix DIR     install the binary into DIR (default: ~/.local/bin)
  --version vX.Y.Z install that release instead of the latest
  --source         build from source even if a release exists (needs go, git)
  --service        also start the daemon at login (systemd user service)
  --uninstall      remove the binary and the service (keeps keys, chats, files)
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--prefix) [ $# -ge 2 ] || die "--prefix needs a directory"; PREFIX=$2; shift 2 ;;
	--prefix=*) PREFIX=${1#*=}; shift ;;
	--version) [ $# -ge 2 ] || die "--version needs a tag"; VERSION=$2; shift 2 ;;
	--version=*) VERSION=${1#*=}; shift ;;
	--source) SOURCE=1; shift ;;
	--service) SERVICE=1; shift ;;
	--uninstall) UNINSTALL=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "unknown option: $1 (see --help)" ;;
	esac
done

[ "$(uname -s)" = Linux ] || die "this script is for Linux; on Windows use scripts/install.ps1"
case "$PREFIX" in /*) ;; *) die "--prefix must be an absolute path" ;; esac
BIN="${PREFIX}/ghostlink"

uninstall() {
	if [ -f "$UNIT" ]; then
		if have systemctl; then systemctl --user disable --now ghostlink 2>/dev/null || true; fi
		rm -f "$UNIT"
		if have systemctl; then systemctl --user daemon-reload 2>/dev/null || true; fi
		say "removed the systemd service"
	fi
	if [ -e "$BIN" ]; then
		rm -f "$BIN"
		say "removed $BIN"
	fi
	say "your identity, chats and received files were left in place:"
	say "  ${XDG_CONFIG_HOME:-$HOME/.config}/ghostlink, ${XDG_DATA_HOME:-$HOME/.local/share}/ghostlink, ~/Downloads/GhostLink"
}

if [ "$UNINSTALL" = 1 ]; then
	uninstall
	exit 0
fi

case "$(uname -m)" in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) ARCH="" ;;
esac

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

fetch() { # fetch URL FILE
	if have curl; then
		curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
	elif have wget; then
		wget -q --https-only -O "$2" "$1"
	else
		return 1
	fi
}

latest_tag() {
	fetch "https://api.github.com/repos/${REPO}/releases/latest" "$TMP/release.json" 2>/dev/null || return 1
	sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP/release.json" | head -n 1
}

sha256() {
	if have sha256sum; then
		sha256sum "$1" | awk '{ print $1 }'
	else
		openssl dgst -sha256 "$1" | awk '{ print $NF }'
	fi
}

# install_release TAG: download, verify and unpack the release binary.
install_release() {
	tag=$1
	ver=${tag#v}
	archive="ghostlink_${ver}_linux_${ARCH}.tar.gz"
	base="https://github.com/${REPO}/releases/download/${tag}"
	say "downloading GhostLink ${tag} (linux/${ARCH})"
	fetch "${base}/${archive}" "$TMP/$archive" || die "download failed: ${base}/${archive}"
	fetch "${base}/checksums.txt" "$TMP/checksums.txt" || die "could not download checksums.txt"
	want=$(awk -v f="$archive" '$2 == f { print $1 }' "$TMP/checksums.txt")
	[ -n "$want" ] || die "no checksum for $archive in checksums.txt"
	got=$(sha256 "$TMP/$archive")
	[ "$got" = "$want" ] || die "checksum mismatch for $archive (expected $want, got $got)"
	say "checksum OK"
	mkdir -p "$TMP/x"
	tar -xzf "$TMP/$archive" -C "$TMP/x"
	[ -f "$TMP/x/ghostlink" ] || die "the archive contains no ghostlink binary"
	NEW="$TMP/x/ghostlink"
	CONTRIB="$TMP/x/contrib"
}

# install_source: build from this checkout, or from a fresh clone.
install_source() {
	have go || die "building from source needs Go 1.27.5 or newer (https://go.dev/dl/)"
	here=""
	case "$0" in */*) here=$(cd "${0%/*}" 2>/dev/null && pwd) || here="" ;; esac
	if [ -n "$here" ] && [ -f "$here/../go.mod" ] && grep -q '^module github.com/hamonn/ghostlink$' "$here/../go.mod"; then
		src=$(cd "$here/.." && pwd)
		say "building from the checkout in $src"
	else
		have git || die "building from source needs git"
		src="$TMP/src"
		say "cloning https://github.com/${REPO}"
		if [ -n "$VERSION" ]; then
			git clone --quiet --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git" "$src"
		else
			git clone --quiet --depth 1 "https://github.com/${REPO}.git" "$src"
		fi
	fi
	say "building (this takes a minute the first time)"
	(cd "$src" && CGO_ENABLED=0 go build -trimpath -o "$TMP/ghostlink" ./cmd/ghostlink) || die "build failed"
	NEW="$TMP/ghostlink"
	CONTRIB="$src/contrib"
}

NEW=""
CONTRIB=""
if [ "$SOURCE" = 0 ] && [ -n "$ARCH" ]; then
	tag=$VERSION
	[ -n "$tag" ] || tag=$(latest_tag || true)
	if [ -n "$tag" ]; then
		install_release "$tag"
	else
		say "no release published yet: building from source"
	fi
fi
[ -n "$NEW" ] || install_source

mkdir -p "$PREFIX"
# Replace atomically: a running daemon keeps its old file until restarted.
cp "$NEW" "${BIN}.new"
chmod 0755 "${BIN}.new"
mv -f "${BIN}.new" "$BIN"
"$BIN" --help >/dev/null 2>&1 || die "the installed binary does not run: $BIN"
say "installed $BIN"

if [ "$SERVICE" = 1 ]; then
	have systemctl || die "--service needs systemd (systemctl not found)"
	[ -f "$CONTRIB/systemd/ghostlink.service" ] || die "systemd unit not found in $CONTRIB"
	mkdir -p "$UNIT_DIR"
	# The unit runs %h/.local/bin/ghostlink; point it at the chosen prefix.
	sed "s|^ExecStart=.*|ExecStart=${BIN} daemon|" "$CONTRIB/systemd/ghostlink.service" >"$UNIT"
	chmod 0644 "$UNIT"
	systemctl --user daemon-reload
	systemctl --user enable ghostlink
	systemctl --user restart ghostlink
	say "the daemon now starts at login (systemctl --user status ghostlink)"
elif have systemctl && systemctl --user is-active --quiet ghostlink 2>/dev/null; then
	say "note: the running service still uses the old version; restart it when convenient:"
	say "  systemctl --user restart ghostlink && ghostlink unlock"
fi

# Hints for a working setup.
case ":${PATH}:" in
*":${PREFIX}:"*) ;;
*) say "note: ${PREFIX} is not on your PATH; add it (fish: fish_add_path ${PREFIX}; bash/zsh: export PATH=\"${PREFIX}:\$PATH\")" ;;
esac
if [ -n "${WAYLAND_DISPLAY:-}" ] && ! have wl-copy; then
	say "note: for clipboard sync on Wayland install wl-clipboard (e.g. sudo pacman -S wl-clipboard / sudo apt install wl-clipboard)"
fi

KEYSTORE="${XDG_DATA_HOME:-$HOME/.local/share}/ghostlink/identity.key"
say "next steps:"
if [ ! -f "$KEYSTORE" ]; then
	say "  ghostlink init                 # create this device's identity"
fi
if [ "$SERVICE" = 1 ]; then
	say "  ghostlink unlock               # unlock the background service"
else
	say "  ghostlink daemon --unlock      # run the node (or re-run this script with --service)"
fi
say "  ghostlink tui                  # open the terminal UI"
