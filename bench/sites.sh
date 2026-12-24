#!/bin/sh
# Loads real sites directly and through an inspecting Tipiti, and reports
# differences. Contacts every site in the list, so run it by hand.
#
#   bench/sites.sh <tipitid> [file with one host per line]
set -eu
tipitid=$(realpath "$1")
sites=${2:+$(realpath "$2")}
sites=${sites:-$(dirname "$(realpath "$0")")/sites.txt}
work=$(mktemp -d)
cd "$work"
cat > tipiti.toml <<TOML
[dns]
bind = ["127.0.0.1"]
port = 5453
[panel]
bind = ["127.0.0.1"]
[proxy]
enabled = true
bind = ["127.0.0.1"]
default_exclusions = false
[enroll]
bind = ["127.0.0.1"]
[[filter.list]]
id = "easylist"
url = "https://easylist.to/easylist/easylist.txt"
[[device]]
id = "test"
match = ["127.0.0.1"]
policy = "default"
level = "inspect"
TOML
"$tipitid" --config tipiti.toml --data data 2>log &
daemon=$!
trap 'kill $daemon' EXIT
for _ in $(seq 1 100); do
    curl -fsS -o ca.pem http://127.0.0.1:8081/tipiti-ca.pem 2>/dev/null && break
    sleep 0.2
done
sleep 15 # Lists download and compile.

agent='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'
# Prints "<status> <HTTP version> <seconds> <bytes>".
load() {
    curl -sL --compressed -m 25 -A "$agent" -H 'Accept: text/html,*/*' -H 'Accept-Language: en-US,en' \
        -H 'Sec-Fetch-Dest: document' -H 'Sec-Fetch-Mode: navigate' -H 'Sec-Fetch-Site: none' "$@" \
        -w '%{http_code} %{http_version} %{time_total} %{size_download}' 2>/dev/null || true
}
same=0
total=0
printf '%-28s %-34s %-34s %s\n' site direct inspected verdict
while read -r site; do
    [ -n "$site" ] || continue
    total=$((total + 1))
    direct=$(load -o direct.html "https://$site/")
    through=$(load -o through.html -x http://127.0.0.1:8080 --cacert ca.pem "https://$site/")
    verdict=DIFFERENT
    if [ "${direct%% *}" = "${through%% *}" ]; then
        verdict=same
        same=$((same + 1))
    fi
    grep -q '<style nonce=\|<script nonce=' through.html 2>/dev/null && verdict="$verdict, rewritten"
    printf '%-28s %-34s %-34s %s\n' "$site" "$direct" "$through" "$verdict"
    : > direct.html; : > through.html
done < "$sites"
echo "$same of $total sites answered with the same status"
token=$(sed 's/.*"token":"\([^"]*\)".*/\1/' data/local.json)
curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8053/api/v1/proxy
echo
