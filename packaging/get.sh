#!/bin/sh
# Downloads a release for this machine, checks it and runs its installer:
#
#   curl -fsSL https://raw.githubusercontent.com/ampulex-dev/ampulex/main/packaging/get.sh | sudo sh
#   curl -fsSL https://raw.githubusercontent.com/ampulex-dev/ampulex/main/packaging/get.sh | sudo sh -s 0.1.0
#
# Running it again upgrades. It needs systemd, and curl or what stands in for it.
set -eu

repository=ampulex-dev/ampulex
# For the test, which has its own server.
site=${AMPULEX_SITE:-https://github.com}
api=${AMPULEX_API:-https://api.github.com}

stop() { echo "get.sh: $*" >&2; exit 1; }

# Only HTTPS, also after a redirect, except for the server of the test.
fetch() {
    case $1 in
        https://*) curl -fsSL --proto '=https' --retry 3 "$@" ;;
        *) curl -fsSL "$@" ;;
    esac
}

newest_version() {
    # The address of the newest release leads to its tag, without the limits of
    # the API. Without a stable release, it leads to the list of all.
    address=$(curl -fsS -o /dev/null -w '%{redirect_url}' "$site/$repository/releases/latest") || return 1
    case $address in
        */tag/v*) echo "${address##*/tag/v}"; return ;;
    esac
    fetch "$api/repos/$repository/releases?per_page=1" | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -n 1
}

install_release() {
    [ "$(id -u)" -eq 0 ] || stop "run it as root, as in: curl ... | sudo sh"
    [ ! -e /etc/openwrt_release ] || stop "OpenWrt has a package of its own, see packaging/openwrt in the repository"
    [ -d /run/systemd/system ] || stop "this system does not run systemd. The README has the command for Docker"
    case $(uname -m) in
        x86_64 | amd64) machine=x86_64 ;;
        aarch64 | arm64) machine=aarch64 ;;
        *) stop "no programs for this processor: $(uname -m) | expected: x86_64 or aarch64. You can build Ampulex yourself" ;;
    esac
    version=${1:-$(newest_version)} || stop "cannot reach $site"
    version=${version#v}
    case $version in
        '' | *[!0-9A-Za-z.-]*) stop "invalid version: \"$version\" | expected: one like 0.1.0" ;;
    esac

    archive=ampulex-$version-linux-$machine.tar.gz
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    echo "Downloading Ampulex $version for $machine"
    for file in "$archive" SHA256SUMS; do
        fetch -o "$work/$file" "$site/$repository/releases/download/v$version/$file" ||
            stop "cannot download $file of version $version"
    done
    (cd "$work" && awk -v file="$archive" '$2 == file || $2 == "*" file' SHA256SUMS > wanted &&
        [ -s wanted ] && sha256sum -c --quiet wanted) || stop "$archive does not match its checksum, nothing was installed"
    tar -C "$work" --no-same-owner -xzf "$work/$archive"
    # Through sh, because /tmp of some servers lets no program start.
    sh "$work/${archive%.tar.gz}/install.sh"
}

# The last line, so that a download which breaks off runs nothing.
install_release "$@"
