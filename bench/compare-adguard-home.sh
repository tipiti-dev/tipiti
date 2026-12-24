#!/bin/sh
# Runs Tipiti and AdGuard Home one after the other with the same 500,000
# domains and the same load, and prints memory, throughput and latency.
# Both answer from local data, so no upstream is involved.
#
#   bench/compare-adguard-home.sh <tipitid> <AdGuardHome> <load generator>
set -eu
tipitid=$(realpath "$1")
adguard=$(realpath "$2")
load=$(realpath "$3")
work=$(mktemp -d)
cd "$work"
awk 'BEGIN { srand(7); for (n = 0; n < 500000; n++) printf "||%x-%d.ads%d.example^\n", int(rand() * 1e9), n, n % 9973 }' > list.txt
for n in $(seq 1 400); do echo "host$n.allowed.test"; done > names.txt
awk 'NR % 1250 == 1 { gsub(/[|^]/, ""); print }' list.txt >> names.txt

measure() { # <name> <port> <pid of the process group leader>
    pids=$3
    for pid in $3; do pids="$pids $(cat /proc/"$pid"/task/*/children 2>/dev/null)"; done
    ticks() { for pid in $pids; do awk '{print $14 + $15}' "/proc/$pid/stat"; done | awk '{s += $1} END {print s}'; }
    rss() { for pid in $pids; do awk '/^VmRSS/ {print $2}' "/proc/$pid/status"; done | awk '{s += $1} END {printf "%.1f MiB", s / 1024}'; }
    echo "$1: resident memory when idle $(rss)"
    for flight in 1 32; do
        before=$(ticks)
        result=$("$load" "127.0.0.1:$2" names.txt 10 $flight)
        echo "$1: $flight in flight: $result | CPU $((($(ticks) - before) / 10))%"
    done
    echo "$1: resident memory after load $(rss)"
}

cat > tipiti.toml <<TOML
[dns]
bind = ["127.0.0.1"]
port = 5453
rate_limit = 0
record = [{ name = "*.allowed.test", value = "192.0.2.1", ttl = 60 }]
[panel]
bind = ["127.0.0.1"]
[filter]
list = [{ id = "bench", url = "$work/list.txt" }]
TOML
"$tipitid" --config tipiti.toml --data data 2>/dev/null &
pid=$!
sleep 15
measure Tipiti 5453 $pid
kill $pid
wait $pid || true

mkdir home
cat > home/AdGuardHome.yaml <<YAML
http: { address: 127.0.0.1:3000 }
dns:
  bind_hosts: [127.0.0.1]
  port: 5454
  ratelimit: 0
  upstream_dns: [9.9.9.9]
  bootstrap_dns: [9.9.9.9]
querylog: { enabled: true, file_enabled: false }
filters: [{ enabled: true, url: $work/list.txt, name: bench, id: 1 }]
filtering:
  protection_enabled: true
  filtering_enabled: true
  safe_fs_patterns: [$work/*]
  rewrites: [{ domain: '*.allowed.test', answer: 192.0.2.1, enabled: true }]
schema_version: 29
YAML
"$adguard" -w "$work/home" -c "$work/home/AdGuardHome.yaml" --no-check-update > home/log 2>&1 &
pid=$!
sleep 25
grep -i "error\|fatal" home/log | head -5 || true
measure "AdGuard Home" 5454 $pid
kill $pid
