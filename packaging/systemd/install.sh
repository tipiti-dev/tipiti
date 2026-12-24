#!/bin/sh
# Installs or upgrades Tipiti on a Linux system with systemd:
#
#   sudo packaging/systemd/install.sh target/release
#   sudo packaging/systemd/install.sh --uninstall
#
# Uninstalling keeps /etc/tipiti, /var/lib/tipiti and /var/lib/tipiti-proxy.
set -eu

here=$(dirname "$(realpath "$0")")
[ "$(id -u)" -eq 0 ] || { echo "install.sh: run it as root" >&2; exit 1; }

if [ "${1:-}" = --uninstall ]; then
    systemctl disable --now tipitid.service || true
    # The daemon removes its firewall rules when it stops. This covers a crash.
    if command -v nft >/dev/null; then nft delete table inet tipiti 2>/dev/null || true; fi
    rm -f /etc/systemd/system/tipitid.service /etc/sysusers.d/tipiti.conf /usr/bin/tipitid /usr/bin/tipiti
    systemctl daemon-reload
    echo "Tipiti is removed. Configuration and data are still in /etc/tipiti and /var/lib/tipiti*."
    exit 0
fi

programs=${1:?usage: install.sh <directory with tipitid and tipiti> | --uninstall}
for program in tipitid tipiti; do
    [ -x "$programs/$program" ] || { echo "install.sh: $programs/$program is missing" >&2; exit 1; }
done
install -Dm644 "$here/tipiti.sysusers" /etc/sysusers.d/tipiti.conf
systemd-sysusers tipiti.conf
install -d -m 755 /etc/tipiti
# A new file replaces the old one, so a running daemon keeps its own copy.
for program in tipitid tipiti; do install -m755 "$programs/$program" /usr/bin/; done
install -m644 "$here/tipitid.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable tipitid.service
systemctl restart tipitid.service
echo "Tipiti is running. Open the setup address from: journalctl -u tipitid | grep setup"
