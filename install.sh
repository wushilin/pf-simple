#!/bin/sh
# install.sh: install pf-client and pf-client-quic from a pf-simple release,
# checked against the release's SHA256SUMS, then ask what to set up.
#
#   curl -fsSL https://github.com/wushilin/pf-simple/releases/latest/download/install.sh | sh
#
# On a terminal it then asks whether to make this machine's SSH server
# reachable (ssh-server), set up an ssh alias to reach one (ssh-client),
# or stop there. Without a terminal it only installs. To skip the question:
#
#   ... | sh -s -- ssh-server
#   ... | sh -s -- ssh-client
#
# Anything after ssh-server or ssh-client goes to "pf-client-quic setup"
# (see "pf-client-quic setup --help").
#
# Environment:
#   PF_VERSION        the release to install, such as 0.17.1 (default: the latest)
#   PF_BIN_DIR        where to install (default: /usr/local/bin as root,
#                     else ~/.local/bin)
#   PF_DOWNLOAD_BASE  where the release files are, for a mirror (default:
#                     the GitHub release)

set -eu

say() { printf '%s\n' "$*" >&2; }
die() { say "install.sh: $*"; exit 1; }

setup=""
case "${1:-}" in
"") ;;
ssh-server | ssh-client) setup=$1; shift ;;
-h | --help)
	sed -n '2,24p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
	exit 0
	;;
*) die "unknown argument '$1': give ssh-server, ssh-client, or nothing" ;;
esac

os=$(uname -s)
arch=$(uname -m)
case "$os" in
Linux) os=linux ;;
Darwin) os=darwin ;;
FreeBSD) os=freebsd ;;
*) die "there is no build for $os here; see https://github.com/wushilin/pf-simple/releases" ;;
esac
case "$arch" in
x86_64 | amd64) arch=amd64 ;;
arm64 | aarch64) arch=arm64 ;;
*) die "there is no build for $arch; see https://github.com/wushilin/pf-simple/releases" ;;
esac

repo=https://github.com/wushilin/pf-simple
base=${PF_DOWNLOAD_BASE:-}
if [ -z "$base" ]; then
	if [ -n "${PF_VERSION:-}" ]; then
		base="$repo/releases/download/v${PF_VERSION#v}"
	else
		base="$repo/releases/latest/download"
	fi
fi

fetch() { # url file
	if command -v curl >/dev/null 2>&1; then
		curl -fsSL --proto-redir =https -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		wget -q -O "$2" "$1"
	else
		die "this needs curl or wget"
	fi
}

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d ' ' -f 1
	elif command -v sha256 >/dev/null 2>&1; then
		sha256 -q "$1"
	else
		die "this needs sha256sum, shasum or sha256 to check the download"
	fi
}

tmp=$(mktemp -d "${TMPDIR:-/tmp}/pf-install.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 130' INT TERM

archive="pf-simple-$os-$arch.tar.gz"
say "Downloading $archive from $base ..."
fetch "$base/$archive" "$tmp/$archive" || die "the download failed: $base/$archive"
fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" ||
	die "this release has no SHA256SUMS to check the download against (releases have it since pf-simple 0.17.1): set PF_VERSION to a newer one"
want=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
[ -n "$want" ] || die "SHA256SUMS does not list $archive"
got=$(sha256 "$tmp/$archive")
[ "$got" = "$want" ] || die "the download is damaged or not the release's: $archive has SHA-256 $got, SHA256SUMS says $want"
say "Checksum OK."

mkdir "$tmp/x"
tar -xzf "$tmp/$archive" -C "$tmp/x" "pf-client-$os-$arch" "pf-client-quic-$os-$arch" ||
	die "$archive does not hold pf-client-$os-$arch and pf-client-quic-$os-$arch"

if [ -n "${PF_BIN_DIR:-}" ]; then
	dir=$PF_BIN_DIR
elif [ "$(id -u)" = 0 ]; then
	dir=/usr/local/bin
else
	dir=$HOME/.local/bin
fi
mkdir -p "$dir"
for p in pf-client pf-client-quic; do
	# Through a temporary file beside it: a running copy is not disturbed.
	cp "$tmp/x/$p-$os-$arch" "$dir/.$p.new"
	chmod 755 "$dir/.$p.new"
	mv -f "$dir/.$p.new" "$dir/$p"
done
say "Installed $("$dir/pf-client-quic" --version) and pf-client in $dir."
case ":$PATH:" in
*":$dir:"*) ;;
*) say "Note: $dir is not in your PATH; add it, or run the programs by their full path." ;;
esac

rm -rf "$tmp"
trap - EXIT
# The setup asks questions: it reads the terminal, also when this script
# itself came through a pipe.
tty=yes
(exec </dev/tty) 2>/dev/null || tty=no
if [ -z "$setup" ]; then
	[ "$tty" = yes ] || exit 0
	say ""
	say "What would you like to set up?"
	say "  1) Make this machine's SSH server reachable through a pf-simple server"
	say "  2) An ssh alias, to reach a machine set up with 1)"
	say "  3) Nothing for now"
	while :; do
		printf 'Choose 1, 2 or 3 [3]: ' >&2
		read -r answer </dev/tty || answer=3
		case "$answer" in
		1) setup=ssh-server; break ;;
		2) setup=ssh-client; break ;;
		"" | 3)
			say "Done. Later: \"$dir/pf-client-quic setup ssh-server\" or \"... setup ssh-client\"."
			exit 0
			;;
		esac
	done
elif [ "$tty" = no ]; then
	die "the setup asks questions, and there is no terminal: run \"$dir/pf-client-quic setup $setup --help\" to answer them with flags"
fi
say ""
exec "$dir/pf-client-quic" setup "$setup" "$@" </dev/tty
