#!/bin/sh
# Keeps a daemon under load with ever new names and prints its memory. Fails
# when it grows after the first tenth of the run.
#
#   bench/soak.sh <tipitid> <load generator> <minutes>
set -eu
tipitid=$(realpath "$1")
load=$(realpath "$2")
minutes=$3
work=$(mktemp -d)
cd "$work"
common='[filter]
list = []
[panel]
enabled = false'
printf '%s\n[dns]\nbind = ["127.0.0.1"]\nport = 5454\nrate_limit = 0\nrecord = [{ name = "*.test", value = "192.0.2.1", ttl = 300 }]\n' "$common" > upstream.toml
sed -i 's/"\*.test"/"*.example"/' upstream.toml
printf '%s\n[dns]\nbind = ["127.0.0.1"]\nport = 5453\nrate_limit = 0\n[[dns.pool]]\nname = "main"\nupstreams = ["udp://127.0.0.1:5454"]\n[limits]\nlog_disk = "8MiB"\n' "$common" > main.toml
"$tipitid" --config upstream.toml --data upstream 2>/dev/null &
upstream=$!
"$tipitid" --config main.toml --data main 2>/dev/null &
daemon=$!
trap 'kill $upstream $daemon 2>/dev/null' EXIT
sleep 2
rss() { for pid in $daemon $(cat /proc/$daemon/task/*/children); do awk '/^VmRSS/ {print $2}' "/proc/$pid/status"; done | awk '{s += $1} END {print s}'; }
descriptors() { for pid in $daemon $(cat /proc/$daemon/task/*/children); do ls "/proc/$pid/fd"; done | wc -l; }
early=0
for minute in $(seq 1 "$minutes"); do
    awk -v m="$minute" 'BEGIN { for (n = 0; n < 200000; n++) print "n" n ".m" m ".example" }' > names.txt
    result=$("$load" 127.0.0.1:5453 names.txt 58 16)
    now=$(rss)
    echo "minute $minute: $now KiB, $(descriptors) descriptors | $result"
    if [ "$minute" -le $((minutes / 10 + 1)) ]; then early=$now; fi
done
[ "$(rss)" -le $((early * 11 / 10)) ] || { echo "memory grew from $early to $(rss) KiB"; exit 1; }
echo "memory is bounded: $early KiB early, $(rss) KiB at the end, log on disk $(du -sk main/log | cut -f1) KiB"
