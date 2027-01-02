#!/bin/sh
# Transparent mode and privilege separation on a simulated network. Needs root,
# nftables, iproute2, curl and Python, as in the development container:
#
#   crates/ampulexd/tests/gateway.sh target/debug/ampulexd
#
#   client (10.9.0.2, fd09::2) -- router with ampulexd -- origin (198.51.100.2, 2001:db8::2)
#                                                             ... behind it 203.0.113.2, 2001:db8:1::2
#
# The addresses behind the origin stand for the internet: the router only has a
# route to them. The origin's own addresses are on networks of the router: local
# ones (10.8.0.2, fd08::2) and public ones (198.51.100.2, 2001:db8::2), like a
# guest network with a prefix of the provider.
set -eu

work=$(mktemp -d)
chmod 755 "$work"
# In a directory that the daemon's users cannot enter.
mkdir -m 700 "$work/private"
cp "$1" "$work/private/ampulexd"
ampulexd=$work/private/ampulexd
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
is_direct() { [ "$(fetch 203.0.113.2 1 blocked.example)" = "origin 200" ]; }
transparent_to() { on router nft list table inet ampulex | grep -q "ip6 daddr $1 return"; }
not_transparent_to() { ! transparent_to "$1"; }
start() {
    ip netns exec router "$ampulexd" --config "$work/ampulex/ampulex.toml" --data "$work/data" 2>>"$work/log" &
    supervisor=$!
    wait_until 20 redirects || { cat "$work/log"; api /proxy; echo "FAILED: transparent mode did not start"; exit 1; }
}

cleanup() {
    [ -z "$supervisor" ] || kill "$supervisor" 2>/dev/null || true
    for ns in client router origin; do ip netns pids "$ns" | xargs -r kill 2>/dev/null || true; ip netns del "$ns" || true; done
    wait
    rm -rf "$work" || true
}
trap cleanup EXIT

for name in ampulex ampulex-proxy; do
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
on origin ip addr add 203.0.113.2/32 dev lo
on origin ip -6 addr add 2001:db8:1::2/128 dev lo nodad
on router ip route add 203.0.113.2/32 via 198.51.100.2
on router ip -6 route add 2001:db8:1::2/128 via 2001:db8::2

mkdir "$work/ampulex"
# Answers every path with its text, and /host also with the Host header.
cat > "$work/web.py" <<'PYTHON'
import http.server, socket, sys
class Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        named = " for " + self.headers["Host"] if self.path == "/host" else ""
        body = (sys.argv[2] + named).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
if len(sys.argv) > 3:
    Server.address_family = socket.AF_INET
    Server((sys.argv[3], int(sys.argv[1])), Page).serve_forever()
Server(("::", int(sys.argv[1])), Page).serve_forever()
PYTHON
on origin python3 "$work/web.py" 80 origin >/dev/null 2>&1 &
on origin python3 "$work/web.py" 2222 "other port" >/dev/null 2>&1 &
# Takes QUIC datagrams, so that only the router can reject one.
on origin python3 -c 'import socket,time
sockets = [socket.socket(f, socket.SOCK_DGRAM) for f in (socket.AF_INET, socket.AF_INET6)]
sockets[1].setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
for s, any in zip(sockets, ("0.0.0.0", "::")): s.bind((any, 443))
time.sleep(3600)' &
cat > "$work/ampulex/ampulex.toml" <<TOML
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
check "IPv4: allowed host" "origin 200" "$(fetch 203.0.113.2 3 good.example)"
check "IPv6: allowed host" "origin 200" "$(fetch '[2001:db8:1::2]' 3 good.example)"
check "IPv4: blocked host" 403 "$(fetch 203.0.113.2 3 blocked.example | tail -c 3)"
check "IPv6: blocked host" 403 "$(fetch '[2001:db8:1::2]' 3 blocked.example | tail -c 3)"
on client ip addr add 10.9.0.3/24 dev eth0
check "IPv4: other local networks are left alone" "origin 200" "$(fetch 10.8.0.2 3 blocked.example)"
check "IPv6: other local networks are left alone" "origin 200" "$(fetch '[fd08::2]' 3 blocked.example)"
check "IPv4: other ports work" "other port" "$(on client curl -s -m 3 http://203.0.113.2:2222/)"
check "IPv6: other ports work" "other port" "$(on client curl -s -m 3 'http://[2001:db8:1::2]:2222/')"
asked() { on client curl -s -m 3 -H 'Host: good.example:2222' "http://$1/host"; }
check "IPv4: the Host header chooses no other port" "origin for good.example:2222" "$(asked 203.0.113.2)"
check "IPv6: the Host header chooses no other port" "origin for good.example:2222" "$(asked '[2001:db8:1::2]')"
check "ping works" yes "$(on client ping -c 1 -W 2 203.0.113.2 >/dev/null && echo yes)"
check "a device with level dns is not redirected" "origin 200" \
    "$(on client curl -s -m 3 --interface 10.9.0.3 -w ' %{http_code}' --resolve blocked.example:80:203.0.113.2 http://blocked.example/)"
quic() { # A rejected datagram makes the next send fail at once.
    on client python3 -c 'import socket,sys,time
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
s.connect((sys.argv[1], 443))
s.send(b"x"); time.sleep(0.3)
try: s.send(b"x"); print("sent")
except ConnectionRefusedError: print("rejected")' "$1"
}
check "IPv4: QUIC is rejected" rejected "$(quic 203.0.113.2)"
check "IPv6: QUIC is rejected" rejected "$(quic 2001:db8:1::2)"
check "IPv4: QUIC to other local networks is left alone" sent "$(quic 10.8.0.2)"
check "IPv6: QUIC to other local networks is left alone" sent "$(quic fd08::2)"

echo "# IPv4 addresses written as IPv6"
# The client sends what connects to 2001:db8:1::2 to another address instead,
# as a program with raw sockets could.
mapped() { # <IPv4 address>
    on client nft -f - <<NFT
table ip6 mapped
delete table ip6 mapped
table ip6 mapped {
  chain out {
    type filter hook output priority 0;
    ip6 daddr 2001:db8:1::2 tcp dport 80 ip6 daddr set ::ffff:$1
  }
  chain in {
    type filter hook input priority 0;
    ip6 saddr ::ffff:$1 tcp sport 80 ip6 saddr set 2001:db8:1::2
  }
}
NFT
    fetch '[2001:db8:1::2]' 3 good.example | tail -c 5
}
on router ip addr add 192.0.2.77/32 dev lo
on origin ip addr add 100.101.102.103/32 dev lo
on router ip route add 100.101.102.103/32 via 198.51.100.2
ip netns exec router python3 "$work/web.py" 80 loopback 127.0.0.1 >/dev/null 2>&1 &
loopback_server=$!
ip netns exec router python3 "$work/web.py" 80 router 192.0.2.77 >/dev/null 2>&1 &
router_server=$!
on router nft -f - <<'NFT'
table inet seen {
  chain packets {
    type filter hook prerouting priority -300;
    ip6 daddr ::ffff:0:0/96 counter
  }
}
NFT
# The rules of the router: nobody there is for this client.
on router nft -f - <<'NFT'
table inet guard {
  chain input { type filter hook input priority filter; iifname "lan-client" ip daddr 192.0.2.77 tcp dport 80 reject; }
  chain forward { type filter hook forward priority filter; ip daddr 100.101.102.103 tcp dport 80 reject; }
}
NFT
check "a server for this machine alone stays there" none "$(mapped 0.0.0.0)"
check "what the router forbids on its own address stays forbidden" none "$(mapped 192.0.2.77)"
check "what the router forbids behind it stays forbidden" none "$(mapped 100.101.102.103)"
check "such packets reach the router" yes \
    "$(on router nft list table inet seen | grep -q 'packets [1-9]' && echo yes)"
# Should the rules of Ampulex ever redirect one, the proxy refuses it itself.
on router nft -f - <<'NFT'
table inet stray {
  chain connections {
    type nat hook prerouting priority dstnat + 10; policy accept;
    ip6 daddr ::ffff:0:0/96 tcp dport 80 redirect to :8443
    ip daddr 192.0.2.77 tcp dport 80 redirect to :8443
  }
}
NFT
check "the proxy refuses a mapped destination" none "$(mapped 0.0.0.0)"
on client nft delete table ip6 mapped
check "the proxy refuses the router's own address" none "$(fetch 192.0.2.77 3 good.example | tail -c 5)"
on router nft delete table inet stray
on router nft delete table inet guard
on router nft delete table inet seen
kill "$loopback_server" "$router_server"
by_proxy() { on client curl -s -m 5 -x "http://$1:8080" -w ' %{http_code}' "http://$2/" 2>/dev/null | tail -c 3; }
check "the explicit proxy does not reach Tailscale's addresses" 502 "$(by_proxy 10.9.0.1 100.101.102.103)"

echo "# networks of the router with public addresses"
check "IPv4: they are left alone" "origin 200" "$(fetch 198.51.100.2 3 blocked.example)"
check "IPv6: they are left alone" "origin 200" "$(fetch '[2001:db8::2]' 3 blocked.example)"
check "IPv4: QUIC to them is left alone" sent "$(quic 198.51.100.2)"
check "IPv6: QUIC to them is left alone" sent "$(quic 2001:db8::2)"
on router nft -f - <<'NFT'
table inet guard {
  chain forward {
    type filter hook forward priority filter; policy accept;
    ip daddr 198.51.100.2 tcp dport 80 reject
    ip6 daddr 2001:db8::2 tcp dport 80 reject
  }
}
NFT
check "IPv4: what the router forbids there stays forbidden" none "$(fetch 198.51.100.2 3 good.example | tail -c 5)"
check "IPv6: what the router forbids there stays forbidden" none "$(fetch '[2001:db8::2]' 3 good.example | tail -c 5)"
on router nft delete table inet guard
# Should the rules of Ampulex ever miss one, the proxy refuses it itself.
on router nft -f - <<'NFT'
table inet stray {
  chain connections {
    type nat hook prerouting priority dstnat + 10; policy accept;
    ip6 daddr 2001:db8::2 tcp dport 80 redirect to :8443
  }
}
NFT
check "the proxy refuses them as well" none "$(fetch '[2001:db8::2]' 3 good.example | tail -c 5)"
on router nft delete table inet stray
check "IPv4: the explicit proxy does not reach them from another network" 502 "$(by_proxy 10.9.0.1 198.51.100.2)"
check "IPv6: the explicit proxy does not reach them from another network" 502 "$(by_proxy '[fd09::1]' '[2001:db8::2]')"
check "IPv6: the explicit proxy reaches what is farther away" 200 "$(by_proxy '[fd09::1]' '[2001:db8:1::2]')"
# Another change comes just before, as when an interface starts.
on router ip addr add 198.51.100.77/32 dev lan-origin
sleep 0.05
on router ip -6 addr add 2001:db8:2::1/64 dev lan-origin nodad
on origin ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad
added=$(date +%s%N)
check "the rules follow a new address" yes "$(wait_until 20 transparent_to 2001:db8:2::/64 && echo yes)"
# Listeners wait half a second for addresses to settle, the rules do not.
waited=$((($(date +%s%N) - added) / 1000000))
check "the rules follow at once (took $waited ms)" yes "$([ "$waited" -lt 450 ] && echo yes)"
check "a network that appeared is left alone" "origin 200" "$(fetch '[2001:db8:2::2]' 3 blocked.example)"
on router ip addr del 198.51.100.77/32 dev lan-origin
on router ip -6 addr del 2001:db8:2::1/64 dev lan-origin
on origin ip -6 addr del 2001:db8:2::2/64 dev eth0
check "the rules follow a removed address" yes "$(wait_until 20 not_transparent_to 2001:db8:2::/64 && echo yes)"

echo "# queries to other DNS servers"
# Answers every name with 198.18.0.1, also on the port of DNS over TLS.
cat > "$work/names.py" <<'PYTHON'
import socket, socketserver, sys, threading
def answer(query): return query[:2] + b"\x81\x80\0\1\0\1\0\0\0\0" + query[12:] + b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4\xc6\x12\0\1"
class Udp(socketserver.BaseRequestHandler):
    def handle(self): self.request[1].sendto(answer(self.request[0]), self.client_address)
class Tcp(socketserver.BaseRequestHandler):
    def handle(self):
        query = self.request.recv(600)
        if query: reply = answer(query[2:]); self.request.sendall(len(reply).to_bytes(2, "big") + reply)
for kind, handler in ((socketserver.ThreadingUDPServer, Udp), (socketserver.ThreadingTCPServer, Tcp)):
    for family, address in ((socket.AF_INET, sys.argv[1]), (socket.AF_INET6, sys.argv[2])):
        for port in (53, 853):
            server = type("Server", (kind,), {"address_family": family, "allow_reuse_address": True})((address, port), handler)
            threading.Thread(target=server.serve_forever).start()
PYTHON
cat > "$work/ask.py" <<'PYTHON'
import socket, sys
server, protocol, port, source = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4:]
query = b"\1\2\1\0\0\1\0\0\0\0\0\0\4name\7example\0\0\1\0\1"
s = socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM)
s.settimeout(3)
if source: s.bind((source[0], 0))
try:
    s.connect((server, port))
    if protocol == "udp": s.send(query); reply = s.recv(600)
    else: s.sendall(len(query).to_bytes(2, "big") + query); reply = s.recv(600)
    # A server of a network that is not allowed answers without an address.
    print(".".join(map(str, reply[-4:])) if reply[-6:-4] == b"\0\4" else "refused")
except ConnectionRefusedError: print("rejected")
except OSError as error: print(error)
PYTHON
on origin python3 "$work/names.py" 203.0.113.2 2001:db8:1::2 &
ask() { on client python3 "$work/ask.py" "$@"; }
is_other() { [ "$(ask 203.0.113.2 udp 53)" = 198.18.0.1 ] && [ "$(ask 2001:db8:1::2 tcp 853)" = 198.18.0.1 ]; }
check "without the setting, devices reach other servers" yes "$(wait_until 10 is_other && echo yes)"
# A device whose only address of IPv6 is public, as many have.
on router ip -6 addr add 2001:db8:9::1/64 dev lan-client nodad
on client ip -6 addr add 2001:db8:9::2/64 dev eth0 nodad
on origin ip -6 route add 2001:db8:9::/64 via 2001:db8::1
settle() { # <dns.bind>
    sed -i -e "s/^bind = .*# dns\$/bind = [$1] # dns/" "$work/ampulex/ampulex.toml"
    kill -HUP "$supervisor"
}
sed -i -e '0,/^bind = .*/s//bind = ["127.0.0.1"] # dns/' \
    -e 's/^interfaces = \["lan-client"\]/&\nredirect_dns = true\ndns_exempt = ["10.9.0.3"]/' "$work/ampulex/ampulex.toml"
cat >> "$work/ampulex/ampulex.toml" <<'TOML'
[[dns.record]]
name = "name.example"
value = "192.0.2.53"
TOML
settle '"127.0.0.1"'
says() { [ "$(ask "$2" udp 53)" = "$1" ]; }
check "IPv4: refused while DNS does not listen there" yes "$(wait_until 20 says rejected 203.0.113.2 && echo yes)"
check "IPv6: refused while DNS does not listen there" rejected "$(ask 2001:db8:1::2 udp 53)"
settle '"lan"'
check "IPv4: answered here over UDP" yes "$(wait_until 20 says 192.0.2.53 203.0.113.2 && echo yes)"
check "IPv4: answered here over TCP" 192.0.2.53 "$(ask 203.0.113.2 tcp 53)"
check "IPv6: answered here over UDP" 192.0.2.53 "$(ask 2001:db8:1::2 udp 53)"
check "IPv6: answered here over TCP" 192.0.2.53 "$(ask 2001:db8:1::2 tcp 53)"
check "IPv6: answered for a device with a public address" 192.0.2.53 "$(ask 2001:db8:1::2 udp 53 2001:db8:9::2)"
for protocol in udp tcp; do
    check "IPv4: encrypted DNS over $protocol is refused" rejected "$(ask 203.0.113.2 $protocol 853)"
    check "IPv6: encrypted DNS over $protocol is refused" rejected "$(ask 2001:db8:1::2 $protocol 853)"
done
check "an exempt device reaches other servers" "198.18.0.1 198.18.0.1" \
    "$(ask 203.0.113.2 udp 53 10.9.0.3) $(ask 203.0.113.2 tcp 853 10.9.0.3)"
check "the router itself reaches other servers" 198.18.0.1 "$(on router python3 "$work/ask.py" 203.0.113.2 udp 53)"
check "sites still work" "origin 200" "$(fetch 203.0.113.2 3 good.example)"

echo "# privileges"
core=$(pgrep -f -- --supervised | head -1)
proxy=$(proxy_pid)
check "the core has its own user" "$(id -u ampulex)" "$(uid "$core")"
check "the proxy has its own user" "$(id -u ampulex-proxy)" "$(uid "$proxy")"
check "the core can only bind low ports" 0000000000000400 "$(awk '/^CapEff/ {print $2}' "/proc/$core/status")"
check "the proxy has no capabilities" 0000000000000000 "$(awk '/^CapEff/ {print $2}' "/proc/$proxy/status")"
key=$work/data-proxy/root-key.pem
check "the CA key exists" yes "$([ -s "$key" ] && echo yes)"
as() { user=$1; shift; python3 -c 'import os,sys,pwd
user = pwd.getpwnam(sys.argv[1]); os.setgroups([]); os.setgid(user.pw_gid); os.setuid(user.pw_uid)
try: open(sys.argv[2]).read(); print("readable")
except PermissionError: print("denied")' "$user" "$1"; }
check "the core cannot read the CA key" denied "$(as ampulex "$key")"
check "the core cannot read the proxy's memory" denied "$(as ampulex "/proc/$proxy/mem")"
check "the proxy cannot read the core's files" denied "$(as ampulex-proxy "$work/data/local.json")"
check "the panel reports the isolation" yes "$(api /info | grep -q '"isolated_ca":true' && echo yes)"
check "the URL rules are loaded" yes "$(wait_until 20 has_rules && echo yes)"
rules=$(ls "$work/data-proxy/url-rules/"*.rules)
check "the proxy owns the compiled rules" "$(id -u ampulex-proxy)" "$(stat -c %u "$rules")"
check "the core cannot read the compiled rules" denied "$(as ampulex "$rules")"

echo "# failures"
# As an upgrade does: the file is replaced while the daemon runs.
rm "$ampulexd"
cp "$1" "$ampulexd"
kill -KILL "$proxy"
wait_until 20 replaced "$proxy" || true
proxy=$(proxy_pid)
check "the proxy restarts after the program was replaced" ampulexd-proxy "$(cat "/proc/$proxy/comm")"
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
# Redirected while the rules are still there, and then nobody decides.
fetch 203.0.113.2 15 blocked.example > "$work/unanswered" &
unanswered=$!
measure "frozen core"
wait "$unanswered"
check "without an answer of the core nothing is reached" 503 "$(tail -c 3 "$work/unanswered")"
kill -CONT "$core"
wait_until 40 redirects || true
kill -KILL "$supervisor"
measure "killed supervisor"
sleep 1
check "queries reach other servers again" 198.18.0.1 "$(ask 203.0.113.2 udp 53)"
check "children end with the supervisor" "" "$(ip netns pids router)"

echo "# leftovers"
check "expired rules may remain until the next start" yes "$(on router nft list tables | grep -q ampulex && echo yes)"
start
check "it works again" 403 "$(fetch 203.0.113.2 3 blocked.example | tail -c 3)"
kill -TERM "$supervisor"
wait "$supervisor" || check "a clean exit" 0 $?
check "no rule is left" "" "$(on router nft list tables)"
check "no process is left" "" "$(ip netns pids router)"
check "traffic flows directly" "origin 200" "$(fetch 203.0.113.2 3 blocked.example)"

[ "$failures" -eq 0 ] || { echo "$failures checks failed"; tail -20 "$work/log"; exit 1; }
echo "all checks passed"
