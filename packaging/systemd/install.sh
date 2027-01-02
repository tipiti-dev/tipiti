#!/bin/sh
# Installs or upgrades Ampulex on a Linux system with systemd:
#
#   sudo ./install.sh                                  from a release
#   sudo packaging/systemd/install.sh target/release   from a build
#   sudo ./install.sh --uninstall
#
# Uninstalling keeps /etc/ampulex, /var/lib/ampulex and /var/lib/ampulex-proxy.
set -eu

here=$(dirname "$(realpath "$0")")
[ "$(id -u)" -eq 0 ] || { echo "install.sh: run it as root" >&2; exit 1; }

if [ "${1:-}" = --uninstall ]; then
    systemctl disable --now ampulexd.service || true
    # The daemon removes its firewall rules when it stops. This covers a crash.
    if command -v nft >/dev/null; then nft delete table inet ampulex 2>/dev/null || true; fi
    rm -f /etc/systemd/system/ampulexd.service /etc/sysusers.d/ampulex.conf /usr/bin/ampulexd /usr/bin/ampulex
    systemctl daemon-reload
    echo "Ampulex is removed. Configuration and data are still in /etc/ampulex and /var/lib/ampulex*."
    exit 0
fi

programs=${1:-$here}
for program in ampulexd ampulex; do
    [ -f "$programs/$program" ] || { echo "install.sh: $programs/$program is missing | usage: install.sh [directory with ampulexd and ampulex | --uninstall]" >&2; exit 1; }
done
install -Dm644 "$here/ampulex.sysusers" /etc/sysusers.d/ampulex.conf
systemd-sysusers ampulex.conf
install -d -m 755 /etc/ampulex
# A new file replaces the old one, so a running daemon keeps its own copy.
for program in ampulexd ampulex; do install -m755 "$programs/$program" /usr/bin/; done
install -m644 "$here/ampulexd.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable ampulexd.service
systemctl restart ampulexd.service
# systemd counts a program that ends at once, or cannot get its port, as started.
tries=0
until systemctl is-active --quiet ampulexd.service && /usr/bin/ampulexd health 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -ge 15 ]; then
        echo "install.sh: Ampulex is installed, but does not answer DNS. Its last messages:" >&2
        journalctl -u ampulexd --no-pager -n 20 >&2
        exit 1
    fi
    sleep 1
done
# Without a password, the daemon says where to finish the setup each time it starts.
link=$(journalctl -u ampulexd -o cat --no-pager \
    "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value ampulexd.service)" |
    sed -n 's/^ampulexd: finish the setup at //p' | tail -n 1)
if [ -n "$link" ]; then
    echo "Ampulex is running. Finish the setup in a browser:"
    echo
    echo "    $link"
    echo
    echo "The browser warns about the certificate once, because this server made it itself."
else
    echo "Ampulex is running."
fi

# Only said and not done, because only you know which networks may come in.
if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    if ! firewall-cmd --query-service=dns >/dev/null 2>&1 || ! firewall-cmd --query-port=8053/tcp >/dev/null 2>&1; then
        echo "The firewall of this machine keeps other devices out. To let them reach DNS and the panel:"
        echo "    sudo firewall-cmd --permanent --add-service=dns"
        echo "    sudo firewall-cmd --permanent --add-port=8053/tcp"
        echo "    sudo firewall-cmd --reload"
    fi
elif command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then
    if ! ufw status | grep -q '^53[ /]' || ! ufw status | grep -q '^8053[ /]'; then
        echo "The firewall of this machine keeps other devices out. To let them reach DNS and the panel:"
        echo "    sudo ufw allow 53 && sudo ufw allow 8053/tcp"
    fi
fi
