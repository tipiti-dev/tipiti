#!/bin/sh
# Transparent mode and privilege separation on a simulated network. Needs root,
# nftables, iproute2, curl and Python, as in the development container:
#
#   crates/tipitid/tests/gateway.sh target/debug/tipitid
#
#   client (10.9.0.2, fd09::2) -- router with tipitid -- origin (198.51.100.2, 2001:db8::2)
#
# The origin also has local addresses (10.8.0.2, fd08::2), like another network
# behind the same router.
set -eu

work=$(mktemp -d)
chmod 755 "$work"
# In a directory that the daemon's users cannot enter.
mkdir -m 700 "$work/private"
cp "$1" "$work/private/tipitid"
tipitid=$work/private/tipitid
failures=0
supervisor=

check() { # <description> <expected> <actual>
    if [ "$2" = "$3" ]; then echo "ok: $1"; else
        echo "FAILED: $1 | expected: $2 | received: $3"
        failures=$((failures + 1))
    fi
}

on() { ns=$1; shift; ip netns exec "$ns" "$@"; }
# Prints "<status> <body>" of a page on the origin, or "none".
fetch() { on client curl -s -m "${2:-3}" -w ' %{http_code}' --resolve "$3:80:$1" "http://$3/" 2>/dev/null || echo none; }
uid() { awk '/^Uid:/ {print $2}' "/proc/$1/status"; }
api() {
    [ -f "$work/data/local.json" ] || return 1
    token=$(sed 's/.*"token":"\([^"]*\)".*/\1/' "$work/data/local.json")
    on router curl -s -H "Authorization: Bearer $token" "http://127.0.0.1:8053/api/v1$1"
}
proxy_pid() { api /proxy | sed 's/.*"pid":\([0-9]*\).*/\1/'; }
wait_until() { # <seconds> <command...>
    limit=$1; shift
    waited=0
    until "$@"; do
        waited=$((waited + 1))
        [ "$waited" -lt $((limit * 5)) ] || return 1
        sleep 0.2
    done
}
redirects() { api /proxy | grep -q '"transparent":true'; }
has_rules() { api /proxy | grep -q '"rules":[1-9]'; }
replaced() { new=$(proxy_pid); [ "$new" != "$1" ] && [ "$new" != 0 ] && redirects; }
is_direct() { [ "$(fetch 198.51.100.2 1 blocked.example)" = "origin 200" ]; }
start() {
    ip netns exec router "$tipitid" --config "$work/tipiti/tipiti.toml" --data "$work/data" 2>>"$work/log" &
    supervisor=$!
    wait_until 20 redirects || { cat "$work/log"; api /proxy; echo "FAILED: transparent mode did not start"; exit 1; }
}

cleanup() {
    [ -z "$supervisor" ] || kill "$supervisor" 2>/dev/null || true
    for ns in client router origin; do ip netns pids "$ns" | xargs -r kill 2>/dev/null || true; ip netns del "$ns" || true; done
}
trap cleanup EXIT

for name in tipiti tipiti-proxy; do
    grep -q "^$name:" /etc/passwd || useradd -r -M "$name" 2>/dev/null || adduser -S -D -H "$name"
done
for ns in client router origin; do ip netns add "$ns"; on "$ns" ip link set lo up; done
link() { # <namespace> <subnet>
    ip link add lan-"$1" netns router type veth peer name eth0 netns "$1"
    on router ip addr add "10.$2.0.1/24" dev lan-"$1"
    on router ip -6 addr add "fd0$2::1/64" dev lan-"$1" nodad
    on router ip link set lan-"$1" up
    on "$1" ip addr add "10.$2.0.2/24" dev eth0
    on "$1" ip -6 addr add "fd0$2::2/64" dev eth0 nodad
    on "$1" ip link set eth0 up
    on "$1" ip route add default via "10.$2.0.1"
    on "$1" ip -6 route add default via "fd0$2::1"
}
link client 9
link origin 8
on router ip addr add 198.51.100.1/24 dev lan-origin
on origin ip addr add 198.51.100.2/24 dev eth0
on router ip -6 addr add 2001:db8::1/64 dev lan-origin nodad
on origin ip -6 addr add 2001:db8::2/64 dev eth0 nodad
on router sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

mkdir "$work/site" "$work/tipiti"
printf origin > "$work/site/index.html"
for port in 80 2222; do on origin python3 -m http.server $port --bind :: --directory "$work/site" >/dev/null 2>&1 & done
cat > "$work/tipiti/tipiti.toml" <<TOML
[dns]
bind = ["127.0.0.1"]
[panel]
bind = ["127.0.0.1"]
tls = "off"
[filter]
rules = ["blocked.example", '/ads/*\$script']
[proxy]
enabled = true
default_level = "connection"
bind = ["lan"]
[enroll]
bind = ["lan"]
[transparent]
enabled = true
interfaces = ["lan-client"]
[[device]]
id = "tv"
match = ["10.9.0.3"]
policy = "default"
level = "dns"
[[device]]
id = "laptop"
match = ["10.9.0.4"]
policy = "default"
level = "inspect"
TOML

wait_until 10 is_direct || { echo "FAILED: the simulated network does not work"; exit 1; }
start

echo "# filtering"
check "IPv4: allowed host" "origin 200" "$(fetch 198.51.100.2 3 good.example)"
check "IPv6: allowed host" "origin 200" "$(fetch '[2001:db8::2]' 3 good.example)"
check "IPv4: blocked host" 403 "$(fetch 198.51.100.2 3 blocked.example | tail -c 3)"
check "IPv6: blocked host" 403 "$(fetch '[2001:db8::2]' 3 blocked.example | tail -c 3)"
on client ip addr add 10.9.0.3/24 dev eth0
check "IPv4: other local networks are left alone" "origin 200" "$(fetch 10.8.0.2 3 blocked.example)"
check "IPv6: other local networks are left alone" "origin 200" "$(fetch '[fd08::2]' 3 blocked.example)"
check "IPv4: other ports work" origin "$(on client curl -s -m 3 http://198.51.100.2:2222/)"
check "IPv6: other ports work" origin "$(on client curl -s -m 3 'http://[2001:db8::2]:2222/')"
check "ping works" yes "$(on client ping -c 1 -W 2 198.51.100.2 >/dev/null && echo yes)"
check "a device with level dns is not redirected" "origin 200" \
    "$(on client curl -s -m 3 --interface 10.9.0.3 -w ' %{http_code}' --resolve blocked.example:80:198.51.100.2 http://blocked.example/)"
quic() { # A rejected datagram makes the next send fail at once.
    on client python3 -c 'import socket,sys,time
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.connect((sys.argv[1], 443))
s.send(b"x"); time.sleep(0.3)
try: s.send(b"x"); print("sent")
except ConnectionRefusedError: print("rejected")' "$1"
}
check "IPv4: QUIC is rejected" rejected "$(quic 198.51.100.2)"
check "IPv6: QUIC is rejected" rejected "$(quic 2001:db8::2)"

echo "# privileges"
core=$(pgrep -f -- --supervised | head -1)
proxy=$(proxy_pid)
check "the core has its own user" "$(id -u tipiti)" "$(uid "$core")"
check "the proxy has its own user" "$(id -u tipiti-proxy)" "$(uid "$proxy")"
check "the core can only bind low ports" 0000000000000400 "$(awk '/^CapEff/ {print $2}' "/proc/$core/status")"
check "the proxy has no capabilities" 0000000000000000 "$(awk '/^CapEff/ {print $2}' "/proc/$proxy/status")"
key=$work/data-proxy/root-key.pem
check "the CA key exists" yes "$([ -s "$key" ] && echo yes)"
as() { user=$1; shift; python3 -c 'import os,sys,pwd
user = pwd.getpwnam(sys.argv[1]); os.setgroups([]); os.setgid(user.pw_gid); os.setuid(user.pw_uid)
try: open(sys.argv[2]).read(); print("readable")
except PermissionError: print("denied")' "$user" "$1"; }
check "the core cannot read the CA key" denied "$(as tipiti "$key")"
check "the core cannot read the proxy's memory" denied "$(as tipiti "/proc/$proxy/mem")"
check "the proxy cannot read the core's files" denied "$(as tipiti-proxy "$work/data/local.json")"
check "the panel reports the isolation" yes "$(api /info | grep -q '"isolated_ca":true' && echo yes)"
check "the URL rules are loaded" yes "$(wait_until 20 has_rules && echo yes)"
rules=$(ls "$work/data-proxy/url-rules/"*.rules)
check "the proxy owns the compiled rules" "$(id -u tipiti-proxy)" "$(stat -c %u "$rules")"
check "the core cannot read the compiled rules" denied "$(as tipiti "$rules")"

echo "# failures"
# As an upgrade does: the file is replaced while the daemon runs.
rm "$tipitid"
cp "$1" "$tipitid"
kill -KILL "$proxy"
wait_until 20 replaced "$proxy" || true
proxy=$(proxy_pid)
check "the proxy restarts after the program was replaced" tipitid-proxy "$(cat "/proc/$proxy/comm")"
wait_until 20 has_rules || true
check "the new proxy uses the compiled rules" "$rules" "$(has_rules && ls "$work/data-proxy/url-rules/"*.rules)"
measure() { # <description> <seconds>
    started=$(date +%s)
    wait_until 30 is_direct || true
    elapsed=$(($(date +%s) - started))
    check "$1: direct connections within 10 s (took $elapsed s)" yes "$([ "$elapsed" -le 10 ] && echo yes)"
}
kill -STOP "$proxy"
measure "frozen proxy"
check "the frozen proxy is replaced" yes "$(wait_until 40 replaced "$proxy" && echo yes)"
kill -STOP "$core"
measure "frozen core"
kill -CONT "$core"
wait_until 40 redirects || true
kill -KILL "$supervisor"
measure "killed supervisor"
sleep 1
check "children end with the supervisor" "" "$(ip netns pids router)"

echo "# leftovers"
check "expired rules may remain until the next start" yes "$(on router nft list tables | grep -q tipiti && echo yes)"
start
check "it works again" 403 "$(fetch 198.51.100.2 3 blocked.example | tail -c 3)"
kill -TERM "$supervisor"
wait "$supervisor" || check "a clean exit" 0 $?
check "no rule is left" "" "$(on router nft list tables)"
check "no process is left" "" "$(ip netns pids router)"
check "traffic flows directly" "origin 200" "$(fetch 198.51.100.2 3 blocked.example)"

[ "$failures" -eq 0 ] || { echo "$failures checks failed"; tail -20 "$work/log"; exit 1; }
echo "all checks passed"
