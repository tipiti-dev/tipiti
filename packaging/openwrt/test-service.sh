#!/bin/sh
# Runs the OpenWrt service in an OpenWrt container: boot, upgrade, new
# settings, crash, stop, what a firmware upgrade keeps, the dnsmasq commands of
# the guide and the second DNS server of a pair. Needs Docker.
#
#   packaging/openwrt/test-service.sh <static ampulexd for this processor> <panel archive>
set -eu
case $(uname -m) in
    x86_64) system=openwrt/rootfs:x86-64 ;;
    aarch64) system=openwrt/rootfs:armsr-armv8 ;;
    *) echo "invalid processor: $(uname -m) | expected: x86_64 or aarch64"; exit 1 ;;
esac
ampulexd=$(realpath "$1")
panel=$(realpath "$2")
files=$(realpath "$(dirname "$0")")/ampulex/files
guide=$(realpath "$(dirname "$0")/../../docs/configuration.md")
container=
image=
cleanup() {
    [ -z "$container" ] || docker rm -f "$container" >/dev/null
    [ -z "$image" ] || docker rmi "$image" >/dev/null
}
trap cleanup EXIT
container=$(docker run -d --privileged "$system" sleep infinity)
docker cp -q "$ampulexd" "$container:/usr/bin/ampulexd"
docker cp -q "$files/ampulexd.init" "$container:/etc/init.d/ampulexd"
docker cp -q "$files" "$container:/etc/ampulex"
docker exec "$container" mkdir -p /usr/lib/ampulex
docker cp -q "$files/pair-dhcp" "$container:/usr/lib/ampulex/pair-dhcp"
docker cp -q "$files/ampulex.keep" "$container:/lib/upgrade/keep.d/ampulex"
inside() { docker exec "$container" sh -c "$1"; }
# What the package manager does at installation.
inside 'chmod 755 /etc/init.d/ampulexd /usr/bin/ampulexd /usr/lib/ampulex/pair-dhcp; chown -R root:root /etc/ampulex
echo "ampulex:x:953:953:ampulex:/var/run/ampulex:/bin/false" >> /etc/passwd; echo "ampulex:x:953:" >> /etc/group
mkdir -p /tmp/lock; /etc/init.d/ampulexd enable; rm -rf /tmp/*'
# A boot needs init as the first process, so the prepared system starts again.
image=$(docker commit "$container")
docker rm -f "$container" >/dev/null
container=$(docker run -d --privileged "$image" /sbin/init)

failures=0
check() { # <description> <expected> <received>
    if [ "$2" = "$3" ]; then echo "ok: $1"; else
        echo "FAILED: $1 | expected: $2 | received: $3"
        failures=$((failures + 1))
    fi
}
pid() { inside 'pidof ampulexd' || echo none; }
# The panel starts after DNS, which takes a moment on a slow machine. And while
# the system boots, netifd takes 127.0.0.1 away for a second and puts it back,
# so nothing can connect until it says that the interface is up.
is_serving() {
    inside 'ubus call network.interface.loopback status | grep -q "\"up\": true" && ip -o addr show dev lo | grep -q "127.0.0.1/" &&
        netstat -lnu | grep -q "127.0.0.1:5354 " && netstat -lnt | grep -q "127.0.0.1:8053 "' 2>/dev/null
}
wait_for_service() {
    for _ in $(seq 1 60); do
        if is_serving; then echo yes; return; fi
        sleep 0.5
    done
    echo no
}
# How often the log says so. The log service of a busy machine can take more than
# the 10 seconds that logread gives it, so an answer without the line is no proof.
reloads() {
    for _ in $(seq 1 6); do
        count=$(inside 'logread | grep -c "configuration reloaded"') || true
        [ "${count:-0}" = 0 ] || break
        sleep 1
    done
    echo "${count:-0}"
}
changed() { if [ "$1" = "$2" ]; then echo same; else echo new; fi; }

check "it serves after boot" yes "$(wait_for_service)"
check "it has its own user" ampulex "$(inside 'ps w | awk "/[a]mpulexd --data/ {print \$2}"')"
check "set-password finds the directory of the service" yes \
    "$(inside 'echo password-of-the-test | ampulexd set-password >/dev/null; [ -s /etc/ampulex/data/auth.json ] && echo yes || echo no')"
start_page() { inside 'wget -qO- http://127.0.0.1:8053/' | grep -o -e 'has no panel' -e 'assets/index-[^"]*[.]js'; }
check "without the panel package, a page says so" "has no panel" "$(start_page)"
# What the package "ampulex-panel" installs.
docker exec -i "$container" sh -c 'mkdir -p /usr/share/ampulex/panel; tar -C /usr/share/ampulex/panel -xzf -' < "$panel"
script=$(start_page)
check "with it, the running service has the panel" yes \
    "$(inside "wget -qO- http://127.0.0.1:8053/$script | grep -q /api/v1 && echo yes || echo no")"
first=$(pid)
inside '/etc/init.d/ampulexd start'; sleep 2
check "starting it again changes nothing" same "$(changed "$first" "$(pid)")"
inside 'echo "# changed" >> /etc/ampulex/ampulex.toml; /etc/init.d/ampulexd reload'; sleep 2
check "new settings need no restart" "same 1" "$(changed "$first" "$(pid)") $(reloads)"
inside 'cp /usr/bin/ampulexd /tmp/new; echo >> /tmp/new; mv /tmp/new /usr/bin/ampulexd; /etc/init.d/ampulexd start'; sleep 3
second=$(pid)
check "an upgrade starts the new program" "new yes" "$(changed "$first" "$second") $(wait_for_service)"
inside "kill -9 $second"; sleep 7
check "it comes back after a crash" "new yes" "$(changed "$second" "$(pid)") $(wait_for_service)"
inside '/etc/init.d/ampulexd stop'; sleep 2
check "it stops" none "$(pid)"
check "a firmware upgrade keeps the password, and no lists or logs" "/etc/ampulex/data/auth.json" \
    "$(inside 'sysupgrade -l | grep -e /etc/ampulex/data/auth.json -e /var/lib/ampulex')"

# The n-th block of shell commands below "OpenWrt" in the guide.
commands() {
    awk -v wanted="$1" '/^## /{openwrt = $0 == "## OpenWrt"} /^```$/{run = 0} run
        openwrt && /^```sh$/{run = ++block == wanted}' "$guide"
}
# What OpenWrt's dnsmasq was told, without the lines of this test. The service
# writes to a file that ends in its process id first, which does not count.
dnsmasq_was_told() {
    inside 'cat $(ls /var/etc/dnsmasq.conf.* | grep -v "[.][0-9]*$") | grep -E "^(port|server|no-resolv|cache-size|dhcp-option)=" | sort | tr "\n" " "'
}
# dnsmasq leaves out DHCP on a LAN without a link, which this container may not
# have yet. "force" keeps the LAN in its configuration.
inside 'uci set dhcp.lan.force=1; uci commit dhcp'
settings=$(inside 'uci show dhcp')
told=$(dnsmasq_was_told)
# The address of a paired instance, as ampulexd writes it, and what dnsmasq does then.
helper=/usr/lib/ampulex/pair-dhcp
pairs_with() { # <address, or nothing> <what dnsmasq is to be told>
    if [ -n "$1" ]; then inside "echo '$1' > /tmp/pair-dns"; else inside 'rm -f /tmp/pair-dns'; fi
    for _ in $(seq 1 60); do
        case " $(dnsmasq_was_told)" in *" $2 "*) echo yes; return ;; esac
        sleep 0.5
    done
    dnsmasq_was_told
}
follow() { docker exec -d -e PAIR_DHCP_TEST=1 "$container" "$helper" /tmp/pair-dns; }
inside "$(commands 3)"
firewall_has() { inside "fw4 print 2>/dev/null | grep -c -e '$1'"; }
check "the firewall takes queries to other servers" "2 2" \
    "$(firewall_has 'dport 53 .*DNS-to-Ampulex') $(firewall_has 'dport 853 .*No-DNS-over-TLS')"
inside 'uci delete firewall.ampulex_dns; uci delete firewall.ampulex_dot; uci commit firewall; /etc/init.d/firewall restart'
inside "$(commands 1)"
check "dnsmasq sends its queries to Ampulex" "server=127.0.0.1#5354" \
    "$(dnsmasq_was_told | tr ' ' '\n' | grep '^server=')"
follow
check "dnsmasq also asks the paired instance" yes "$(pairs_with 192.168.1.20 server=192.168.1.20)"
# As in the guide, which does not stop the helper.
inside "$(commands 4)"
without_pair() { # Waits until the helper has taken back what it added.
    for _ in $(seq 1 30); do
        inside 'uci show dhcp | grep -q ampulex_pair' || return 0
        sleep 1
    done
}
without_pair
inside 'killall pair-dhcp'
check "going back restores dnsmasq" "$settings | $told" "$(inside 'uci show dhcp') | $(dnsmasq_was_told)"
inside "$(commands 2)"
check "on port 54, dnsmasq still names the router as DNS server" "dhcp-option=lan,6,0.0.0.0 port=54" \
    "$(dnsmasq_was_told | tr ' ' '\n' | grep -e '^port=' -e ',6,' | tr '\n' ' ' | sed 's/ $//')"
before=$(inside 'uci show dhcp')
follow
check "DHCP names both instances" yes "$(pairs_with 192.168.1.20 dhcp-option=lan,6,0.0.0.0,192.168.1.20)"
check "the address of the other one can change" yes \
    "$(pairs_with 192.168.1.21 dhcp-option=lan,6,0.0.0.0,192.168.1.21)"
check "devices of another network do not get an address that they cannot reach" yes \
    "$(pairs_with 192.168.9.20 dhcp-option=lan,6,0.0.0.0)"
check "DHCP names both again" yes "$(pairs_with 192.168.1.20 dhcp-option=lan,6,0.0.0.0,192.168.1.20)"
both=$(inside 'uci show dhcp')
router=$(inside 'uci get network.lan.ipaddr | cut -d/ -f1')
for wrong in '1.2.3.4;reboot' 999.999.999.999 192.168.1.256 192.168.1 192.168.1.20.1 127.0.0.1 8.8.8.8 "$router"; do
    inside "echo '$wrong' > /tmp/pair-dns; sleep 3"
    check "$wrong changes nothing" "$both" "$(inside 'uci show dhcp')"
done
inside 'uci set dhcp.lan.leasetime=1h; echo 192.168.1.21 > /tmp/pair-dns; sleep 3; uci revert dhcp
    echo 192.168.1.20 > /tmp/pair-dns'
check "it waits while somebody changes these settings" "$both" "$(inside 'uci show dhcp')"
check "after the pairing, DHCP names the router alone" yes "$(pairs_with '' dhcp-option=lan,6,0.0.0.0)"
check "and everything is as before" "$before" "$(inside 'uci show dhcp')"
# Somebody has the other one as a server already.
inside 'uci add_list dhcp.@dnsmasq[0].server=192.168.1.20; uci add_list dhcp.@dnsmasq[0].server=127.0.0.1#5354
    uci commit dhcp'
own=$(inside 'uci show dhcp')
check "the address is there once more" yes "$(pairs_with 192.168.1.20 dhcp-option=lan,6,0.0.0.0,192.168.1.20)"
check "and goes again" yes "$(pairs_with '' dhcp-option=lan,6,0.0.0.0)"
check "what somebody entered themselves stays" "$own" "$(inside 'uci show dhcp')"
inside 'uci del_list dhcp.@dnsmasq[0].server=192.168.1.20; uci del_list dhcp.@dnsmasq[0].server=127.0.0.1#5354
    uci commit dhcp'
check "DHCP names both before the end" yes "$(pairs_with 192.168.1.20 dhcp-option=lan,6,0.0.0.0,192.168.1.20)"
inside 'killall pair-dhcp'
inside "$(commands 5)"
check "going back from port 53 restores dnsmasq" "$settings | $told" "$(inside 'uci show dhcp') | $(dnsmasq_was_told)"
if [ "$failures" -gt 0 ]; then
    inside 'logread | grep ampulexd | tail -20; ls -la /etc/ampulex /var/lib/ampulex' || true
    echo "$failures checks failed"
    exit 1
fi
echo "all checks passed"
